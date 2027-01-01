//! Minimal MCP server over stdio (newline-delimited JSON-RPC 2.0). No SDK dependency:
//! the protocol surface we need is small and this keeps the binary lean and stable.

use crate::ops;
use anyhow::Result;
use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::path::PathBuf;
use sweep_core::platform::Platform;

const PROTOCOL: &str = "2025-06-18";

const INSTRUCTIONS: &str = "disk-sweep finds reclaimable disk space. Workflow: \
1) `overview` to see volume usage and what could not be measured; \
2) `candidates` (and `projects` for code folders) to list removable items with login risk and whether apps are running. \
Each has an `outlook`: `verdict` (`keep`, `delete`, or `ask` when only the human can tell), `why`, and `if_deleted`; pass these on; \
3) `make_plan` with the items the human approved; \
4) show the plan to the human. Deletion is permanent. Never ask for passwords: when a path needs admin rights, give the human the suggested command to run themselves. \
Items with login_risk other than `none`, or `regenerable: false` (VM images, simulator data), need an explicit human decision. \
On macOS, locations that it protects (Desktop, Documents, photos, data of other apps, ...) are left alone and listed in `not_measured`; totals are then lower bounds. Report that; do not work around it, and set `include_protected` only when the human explicitly asked for it.";

const ASK_HOST: &str = "Ask github.com, through the gh command, whether each repository is archived and whether the branch's pull request is open, merged or closed. Uses the network and the human's gh sign-in: set it only when the human asked for it. Other hosts are never asked. Without an answer the result is `unknown`.";

const INCLUDE_PROTECTED: &str = "macOS only. Also open locations that macOS protects. Use this only when the human explicitly asked for it, never on your own: macOS may show permission dialogs, and what is allowed is allowed for the app that runs disk-sweep, and so for everything else started from it, you included. Default false: they are listed in `not_measured`.";

fn include_protected() -> Value {
    json!({"type": "boolean", "description": INCLUDE_PROTECTED})
}

fn schema(props: Value, required: &[&str]) -> Value {
    json!({ "type": "object", "properties": props, "required": required, "additionalProperties": false })
}

pub(crate) fn tools(allow_apply: bool) -> Value {
    let scan_props = json!({
        "depth": {"type": "integer", "description": "Levels of children to return (default 2)."},
        "top": {"type": "integer", "description": "Children kept per level (default 15)."},
        "cache": {"type": "string", "enum": ["use", "refresh", "off"], "description": "Reuse the scan index (default), rebuild it, or skip it."},
        "max_age_hours": {"type": "integer", "description": "Ignore an index older than this (default 168)."},
        "max_seconds": {"type": "integer", "description": "Stop after about this long and return what is known; totals marked `incomplete` are lower bounds. Default: no limit."},
        "include_protected": include_protected()
    });
    let target_props = json!({
        "all_users": {"type": "boolean", "description": "Evaluate every user's home. Other homes are only readable when running as root."},
        "homes": {"type": "array", "items": {"type": "string"}, "description": "Explicit home directories to evaluate."},
        "include_protected": include_protected()
    });
    let mut scan_with_path = scan_props.clone();
    scan_with_path["path"] = json!({"type": "string", "description": "Directory to scan."});
    let mut plan_props = target_props.clone();
    for (k, v) in [
        (
            "rule_ids",
            json!({"type": "array", "items": {"type": "string"}, "description": "Rule IDs to include. Project rules (`project:...`) only take what the outlook advises to delete."}),
        ),
        (
            "paths",
            json!({"type": "array", "items": {"type": "string"}, "description": "Exact candidate paths to include."}),
        ),
        (
            "max_login_risk",
            json!({"type": "string", "enum": ["none", "possible", "high"], "description": "Default none."}),
        ),
        ("min_bytes", json!({"type": "integer"})),
        (
            "include_non_regenerable",
            json!({"type": "boolean", "description": "Allow VM images etc. Only with explicit rule_ids/paths."}),
        ),
        (
            "project_roots",
            json!({"type": "array", "items": {"type": "string"}, "description": "Also include build artifacts found under these roots."}),
        ),
        (
            "project_min_idle_days",
            json!({"type": "integer", "description": "Only look at projects idle this long (default 30, or 0 with project_merged_only or project_ask_host). Does not make recent ones count as unused."}),
        ),
        (
            "project_merged_only",
            json!({"type": "boolean", "description": "Only clean git checkouts whose branch was merged into origin's default branch. The rest is listed in `excluded` with the reason in git.state. Checked again when applying."}),
        ),
        (
            "project_ask_host",
            json!({"type": "boolean", "description": ASK_HOST}),
        ),
    ] {
        plan_props[k] = v;
    }
    let mut list = vec![
        json!({"name": "overview", "description": "Volume capacity, a size tree of the data volume, unreadable locations with hints, APFS snapshots, and the gap between used and measured space.", "inputSchema": schema(scan_props, &[]), "annotations": {"readOnlyHint": true}}),
        json!({"name": "scan", "description": "Size tree of one directory plus its largest files. Uses a persistent index (FSEvents on macOS) so repeat scans are fast.", "inputSchema": schema(scan_with_path, &["path"]), "annotations": {"readOnlyHint": true}}),
        json!({"name": "candidates", "description": "Known removable locations (caches, package caches, build outputs, VM images, protected profiles) with size, login risk, regenerability, whether a related app is running, and an outlook: keep, delete or ask, with the reason. Go by `outlook.verdict`: `status.state` `unblocked` only means that none of the other states (`blocked_running`, `protected`, `unreadable`) was found.", "inputSchema": schema({
            let mut p = target_props.clone(); p["min_mb"] = json!({"type": "integer", "description": "Hide items smaller than this (default 1)."}); p
        }, &[]), "annotations": {"readOnlyHint": true}}),
        json!({"name": "projects", "description": "Build artifacts (node_modules, target, .venv, ...) in project folders, with days since the project changed (`idle_days`) and since its build output was used (`artifact_unused_days`), and an outlook: keep, delete or ask, with the reason. Go by `outlook.verdict`: `status.state` `unblocked` only means that none of the other states (`blocked_running`, `protected`, `unreadable`) was found. `local_folders` lists old folders without a remote; they are the human's data and never part of a plan.", "inputSchema": schema(json!({
            "root": {"type": "string", "description": "Where to search (default: home)."},
            "max_depth": {"type": "integer"}, "min_idle_days": {"type": "integer", "description": "Only projects with at least this many `idle_days`. Their build output may have been used since."},
            "merged_only": {"type": "boolean", "description": "Only clean checkouts whose branch was merged into origin's default branch. The rest is listed in `excluded` with the reason in git.state."},
            "ask_host": {"type": "boolean", "description": ASK_HOST},
            "min_mb": {"type": "integer"},
            "include_protected": include_protected()
        }), &[]), "annotations": {"readOnlyHint": true}}),
        json!({"name": "make_plan", "description": "Freeze a deletion plan to a file. Deletes nothing. Without rule_ids or paths it takes only what the outlook advises to delete; `excluded` lists the rest with the reason. Returns the list and the exact command for the human to apply it.", "inputSchema": schema(plan_props, &[])}),
        json!({"name": "doctor", "description": "Check the installation: version, binary path, Full Disk Access, scan index, and which agents have the skill and MCP server set up.", "inputSchema": schema(json!({"include_protected": include_protected()}), &[]), "annotations": {"readOnlyHint": true}}),
        json!({"name": "rules", "description": "List the rule packs that classify locations.", "inputSchema": schema(json!({"include_protected": include_protected()}), &[]), "annotations": {"readOnlyHint": true}}),
    ];
    list.push(json!({"name": "apply_plan", "description": if allow_apply {
        "Apply a plan file. Works out every item's outlook again and skips what is no longer to be deleted, with the reason. dry_run defaults to true; pass dry_run=false only after the human approved this exact plan."
    } else {
        "Disabled on this server: returns the command for the human to run. Start the server with --allow-apply to enable."
    }, "inputSchema": schema(json!({"plan_file": {"type": "string"}, "dry_run": {"type": "boolean"}, "include_protected": include_protected()}), &["plan_file"]), "annotations": {"destructiveHint": true}}));
    Value::Array(list)
}

pub(crate) fn call(p: &dyn Platform, name: &str, args: Value, allow_apply: bool) -> Result<Value> {
    let include_protected = args
        .get("include_protected")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    match name {
        "overview" => ops::overview(p, &serde_json::from_value(args)?),
        "scan" => ops::scan(p, &serde_json::from_value(args)?),
        "candidates" => {
            let min = args.get("min_mb").and_then(|v| v.as_u64()).unwrap_or(1) << 20;
            let mut a = args.clone();
            if let Some(o) = a.as_object_mut() {
                o.remove("min_mb");
            }
            ops::candidates(p, &serde_json::from_value(a)?, min)
        }
        "projects" => ops::projects(p, &serde_json::from_value(args)?),
        "make_plan" => ops::make_plan(p, &serde_json::from_value(args)?),
        "rules" => ops::list_rules(
            p,
            &ops::TargetArgs {
                include_protected,
                ..Default::default()
            },
        ),
        "doctor" => crate::setup::doctor(p, include_protected),
        "apply_plan" => {
            let file = PathBuf::from(
                args.get("plan_file")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default(),
            );
            if !allow_apply {
                return Ok(json!({
                    "applied": false,
                    "reason": "apply is disabled for agents on this server",
                    "command_for_human": ops::apply_command(p, &file, include_protected),
                }));
            }
            let dry = args
                .get("dry_run")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let target = ops::TargetArgs {
                include_protected,
                ..Default::default()
            };
            ops::apply(p, &file, dry, &target)
        }
        _ => anyhow::bail!("unknown tool {name}"),
    }
}

fn respond(
    out: &mut impl Write,
    id: &Value,
    result: Result<Value, (i64, String)>,
) -> std::io::Result<()> {
    let msg = match result {
        Ok(r) => json!({"jsonrpc": "2.0", "id": id, "result": r}),
        Err((code, m)) => {
            json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": m}})
        }
    };
    writeln!(out, "{msg}")?;
    out.flush()
}

pub fn serve(allow_apply: bool) -> Result<()> {
    let stdin = std::io::stdin();
    let mut out = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let Ok(req) = serde_json::from_str::<Value>(&line) else {
            respond(&mut out, &Value::Null, Err((-32700, "parse error".into())))?;
            continue;
        };
        let Some(id) = req.get("id").cloned() else {
            continue;
        }; // notification
        let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or(json!({}));
        let res = match method {
            "initialize" => Ok(json!({
                "protocolVersion": params.get("protocolVersion").and_then(|v| v.as_str()).unwrap_or(PROTOCOL),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "disk-sweep", "version": env!("CARGO_PKG_VERSION")},
                "instructions": INSTRUCTIONS,
            })),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({"tools": tools(allow_apply)})),
            "tools/call" => {
                let name = params
                    .get("name")
                    .and_then(|n| n.as_str())
                    .unwrap_or("")
                    .to_string();
                let args = params.get("arguments").cloned().unwrap_or(json!({}));
                Ok(
                    match call(ops::platform().as_ref(), &name, args, allow_apply) {
                        Ok(v) => {
                            json!({"content": [{"type": "text", "text": v.to_string()}], "structuredContent": v})
                        }
                        Err(e) => {
                            json!({"content": [{"type": "text", "text": format!("error: {e:#}")}], "isError": true})
                        }
                    },
                )
            }
            _ => Err((-32601, format!("method not found: {method}"))),
        };
        respond(&mut out, &id, res)?;
    }
    Ok(())
}
