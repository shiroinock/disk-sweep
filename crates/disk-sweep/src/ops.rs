//! Operations shared by the CLI and the MCP server. Every function returns JSON so the
//! two front ends stay identical.

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use sweep_core::guard::{Guard, HOW_TO_INCLUDE, INCLUDE_FLAG};
use sweep_core::host::Gh;
use sweep_core::model::{CandidateStatus, LoginRisk};
use sweep_core::outlook::{Verdict, STALE_DAYS};
use sweep_core::plan::{self, Plan, Selection};
use sweep_core::platform::{self, Platform};
use sweep_core::projects::Basis;
use sweep_core::rules::{self, Evaluation};
use sweep_core::scan::{CacheMode, ScanOptions};
use sweep_core::{outlook, overview, projects};

pub fn platform() -> Box<dyn Platform> {
    #[cfg(all(target_os = "macos", feature = "macos"))]
    {
        Box::new(sweep_macos::MacPlatform::default())
    }
    #[cfg(not(all(target_os = "macos", feature = "macos")))]
    {
        Box::new(platform::GenericPlatform)
    }
}

pub fn human(b: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1000.0 && i < U.len() - 1 {
        v /= 1000.0;
        i += 1;
    }
    if i == 0 {
        format!("{b} B")
    } else {
        format!("{v:.1} {}", U[i])
    }
}

/// `homes`: other folders to treat as homes.
pub fn guard(p: &dyn Platform, homes: &[PathBuf], include_protected: bool) -> Guard {
    Guard::new(p.os(), &p.home(), homes, include_protected)
}

/// Says what was left alone. Every operation that looks at the disk returns through here.
pub fn with_left_out(mut v: Value, guard: &Guard) -> Value {
    let places = guard.left_out();
    if !places.is_empty() {
        v["not_measured"] = json!({
            "count": places.len(),
            "reason": "not measured (macOS protects these locations)",
            "note": "These locations were neither opened nor listed, so totals are lower bounds.",
            "how_to_include": HOW_TO_INCLUDE,
            "places": places,
        });
        if let Some(sum) = v.get_mut("summary").and_then(|s| s.as_object_mut()) {
            sum.insert("at_least".into(), json!(true));
        }
    }
    v
}

/// Refuses to write a result to a protected location, before any work is done.
pub fn check_output(p: &dyn Platform, file: &Path, include_protected: bool) -> Result<()> {
    guard(p, &[], include_protected).enter(file)?;
    Ok(())
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ScanArgs {
    pub path: Option<PathBuf>,
    pub depth: Option<usize>,
    pub top: Option<usize>,
    /// "use" (default), "refresh" or "off".
    pub cache: Option<String>,
    pub max_age_hours: Option<u64>,
    /// Return what is known after this long. Default: no limit.
    pub max_seconds: Option<u64>,
    /// Also look where macOS may ask for permission. Only when the human asked for it.
    pub include_protected: bool,
}

impl ScanArgs {
    pub fn options(&self) -> ScanOptions {
        let d = ScanOptions::default();
        ScanOptions {
            depth: self.depth.unwrap_or(d.depth),
            top: self.top.unwrap_or(d.top),
            one_filesystem: true,
            cache: match self.cache.as_deref() {
                Some("refresh") => CacheMode::Refresh,
                Some("off") => CacheMode::Off,
                _ => CacheMode::Use,
            },
            max_age_secs: self
                .max_age_hours
                .map(|h| h * 3600)
                .unwrap_or(d.max_age_secs),
            deadline: self
                .max_seconds
                .and_then(|s| Instant::now().checked_add(Duration::from_secs(s))),
        }
    }
}

pub fn overview(p: &dyn Platform, a: &ScanArgs) -> Result<Value> {
    let guard = guard(p, &[], a.include_protected);
    let ov = overview::overview(&guard, p, &a.options());
    let mut v = serde_json::to_value(&ov)?;
    v["summary"] = json!({
        "used": ov.volume.as_ref().map(|x| human(x.used_bytes)),
        "free": ov.volume.as_ref().map(|x| human(x.free_bytes)),
        "available_important": ov.volume.as_ref().and_then(|x| x.available_important_bytes).map(human),
        "measured": human(ov.measured_bytes),
        "unaccounted": human(ov.unaccounted_bytes),
    });
    Ok(with_left_out(v, &guard))
}

pub fn scan(p: &dyn Platform, a: &ScanArgs) -> Result<Value> {
    let path = a.path.clone().context("`path` is required")?;
    let guard = guard(p, &[], a.include_protected);
    let rep = sweep_core::scan::scan(&guard.enter(&path)?, &a.options(), p);
    let mut v = serde_json::to_value(&rep)?;
    v["summary"] = json!({ "total": human(rep.root.bytes), "files": rep.root.files });
    Ok(with_left_out(v, &guard))
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct TargetArgs {
    /// Evaluate every user's home (needs root to see inside other homes).
    pub all_users: bool,
    /// Explicit homes to evaluate instead of the current user's.
    pub homes: Vec<PathBuf>,
    /// Extra rule pack directories.
    pub rules_dirs: Vec<PathBuf>,
    /// Also look where macOS may ask for permission. Only when the human asked for it.
    pub include_protected: bool,
}

impl TargetArgs {
    pub fn homes(&self, p: &dyn Platform) -> Vec<PathBuf> {
        if !self.homes.is_empty() {
            self.homes.clone()
        } else if self.all_users {
            p.user_homes()
        } else {
            vec![p.home()]
        }
    }

    pub fn rules_dirs(&self, p: &dyn Platform) -> Vec<PathBuf> {
        let mut v = self.rules_dirs.clone();
        let cfg = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| p.home().join(".config"));
        v.push(cfg.join("disk-sweep/rules"));
        v
    }
}

pub fn evaluate(
    guard: &Guard,
    p: &dyn Platform,
    t: &TargetArgs,
) -> Result<(Evaluation, Vec<PathBuf>)> {
    let rules = rules::load_rules(guard, &t.rules_dirs(p))?;
    let homes = t.homes(p);
    let running = p.running();
    Ok((rules::evaluate(guard, &rules, &homes, p, &running), homes))
}

/// Sizes per verdict, so that the listing starts with what it advises.
fn by_outlook<'a>(list: impl Iterator<Item = &'a sweep_core::Candidate>) -> Value {
    let (mut delete, mut keep, mut ask) = (0, 0, 0);
    for c in list {
        match c.outlook.as_ref().map(|o| o.verdict) {
            Some(Verdict::Delete) => delete += c.bytes,
            Some(Verdict::Keep) => keep += c.bytes,
            Some(Verdict::Ask) | None => ask += c.bytes,
        }
    }
    json!({ "delete": human(delete), "keep": human(keep), "ask": human(ask) })
}

/// Explains the fields that are easily taken for something else, in JSON and for humans alike.
fn notes(projects: bool) -> Value {
    let mut v = json!({
        "verdict": "`outlook.verdict` is the advice: `delete` (finished or unused), `keep` (still useful) or `ask` (only the human can tell). Without --rule or --path, `plan` takes only `delete`.",
        "state": "`status.state` is not advice. `unblocked` only means readable, not protected and not known to be in use: it may still be worth keeping, and `apply` may still refuse it, for instance because there is a git repository inside.",
    });
    if projects {
        v["idle_days"] = json!("`idle_days`: in `artifacts`, days since the project itself changed (entries at its top level, or its git index); this is what --min-idle-days filters on. In `local_folders`, days since any file in the folder changed.");
        v["artifact_unused_days"] = json!("`artifact_unused_days`: days since any file in the build output was read, written or linked. It can be much lower than `idle_days`; the lower of the two decides whether something counts as unused.");
    }
    v
}

pub fn candidates(p: &dyn Platform, t: &TargetArgs, min_bytes: u64) -> Result<Value> {
    let guard = guard(p, &t.homes(p), t.include_protected);
    let (eval, homes) = evaluate(&guard, p, t)?;
    let list: Vec<_> = eval
        .candidates
        .iter()
        .filter(|c| c.bytes >= min_bytes || c.status == CandidateStatus::Protected)
        .collect();
    let sum = |f: &dyn Fn(&&sweep_core::Candidate) -> bool| {
        list.iter().filter(|c| f(c)).map(|c| c.bytes).sum::<u64>()
    };
    let rebuildable = sum(&|c| {
        c.status == CandidateStatus::Unblocked && c.login_risk == LoginRisk::None && c.regenerable
    });
    let blocked = sum(&|c| matches!(c.status, CandidateStatus::BlockedRunning { .. }));
    let non_regen = sum(&|c| c.status == CandidateStatus::Unblocked && !c.regenerable);
    let v = json!({
        "homes": homes,
        "summary": {
            "by_outlook": by_outlook(list.iter().copied()),
            "rebuildable_unblocked": human(rebuildable),
            "blocked_by_running_apps": human(blocked),
            "needs_decision_not_regenerable": human(non_regen),
        },
        "notes": notes(false),
        "candidates": list.iter().map(|c| {
            let mut v = serde_json::to_value(c).unwrap();
            v["size"] = json!(human(c.bytes));
            v
        }).collect::<Vec<_>>(),
    });
    Ok(with_left_out(v, &guard))
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ProjectArgs {
    pub root: Option<PathBuf>,
    pub max_depth: Option<usize>,
    pub min_idle_days: Option<u64>,
    pub merged_only: bool,
    /// Query github.com about the repositories with `gh`. Only when the human asked for it.
    pub ask_host: bool,
    pub min_mb: Option<u64>,
    /// Also look where macOS may ask for permission. Only when the human asked for it.
    pub include_protected: bool,
}

/// For what `merged_only` left out.
fn not_merged_json(a: &projects::ProjectArtifact) -> Value {
    json!({
        "path": a.candidate.path,
        "size": human(a.candidate.bytes),
        "git": a.git,
        "why": "not known to be merged",
    })
}

/// For what the plan left out because of its outlook.
fn left_out_json(c: &sweep_core::Candidate) -> Value {
    json!({
        "path": c.path,
        "size": human(c.bytes),
        "rule": c.rule_id,
        "why": c.outlook.as_ref().map(|o| &o.why),
    })
}

pub fn projects(p: &dyn Platform, a: &ProjectArgs) -> Result<Value> {
    let root = a.root.clone().unwrap_or_else(|| p.home());
    let guard = guard(p, &[], a.include_protected);
    let scope = guard.enter(&root)?;
    let min = a.min_mb.unwrap_or(10) << 20;
    let max_depth = a.max_depth.unwrap_or(6);
    let mut found: Vec<_> = projects::find(&scope, max_depth, a.min_idle_days.unwrap_or(0))
        .into_iter()
        .filter(|p| p.candidate.bytes >= min)
        .collect();
    let stale_days = outlook::stale_days(a.min_idle_days);
    let gh = a.ask_host.then(Gh::find);
    projects::judge(&guard, &mut found, stale_days, gh.as_ref());
    let (found, excluded) = if a.merged_only {
        projects::split_merged(found)
    } else {
        (found, Vec::new())
    };
    let mut folders = if a.merged_only {
        Vec::new()
    } else {
        projects::local_folders(&scope, max_depth, stale_days, &p.home())
    };
    folders.retain(|f| f.bytes >= min);
    // `make_plan` refuses anything that is in use, so do not promise it. What holds a protected
    // location is refused as well, but no app is in the way.
    let with = |f: fn(&CandidateStatus) -> bool| -> Vec<_> {
        found.iter().filter(|p| f(&p.candidate.status)).collect()
    };
    let unblocked = with(|s| *s == CandidateStatus::Unblocked);
    let blocked = with(|s| matches!(s, CandidateStatus::BlockedRunning { .. }));
    let sum =
        |v: &[&projects::ProjectArtifact]| -> u64 { v.iter().map(|p| p.candidate.bytes).sum() };
    let v = json!({
        "root": root,
        "summary": {
            "by_outlook": by_outlook(found.iter().map(|p| &p.candidate)),
            "unblocked": human(sum(&unblocked)),
            "unblocked_count": unblocked.len(),
            "blocked_by_running_apps": human(sum(&blocked)),
        },
        "notes": notes(true),
        "artifacts": found.iter().map(|a| {
            let mut v = serde_json::to_value(a).unwrap();
            v["size"] = json!(human(a.candidate.bytes));
            v
        }).collect::<Vec<_>>(),
        // Why `merged_only` left something out.
        "excluded": excluded.iter().map(not_merged_json).collect::<Vec<_>>(),
        // The human's own data: to look at, never part of a plan.
        "local_folders": folders.iter().map(|f| {
            let mut v = serde_json::to_value(f).unwrap();
            v["size"] = json!(human(f.bytes));
            v
        }).collect::<Vec<_>>(),
    });
    Ok(with_left_out(v, &guard))
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct PlanArgs {
    #[serde(flatten)]
    pub target: TargetArgs,
    #[serde(flatten)]
    pub selection: Selection,
    /// Also consider build artifacts under these project roots.
    pub project_roots: Vec<PathBuf>,
    /// Default 30, or 0 with `project_merged_only` or `project_ask_host`: finished work need
    /// not age first.
    pub project_min_idle_days: Option<u64>,
    pub project_merged_only: bool,
    /// Query github.com about the repositories with `gh`. Only when the human asked for it.
    pub project_ask_host: bool,
    pub out: Option<PathBuf>,
}

pub fn default_plan_path() -> PathBuf {
    std::env::temp_dir().join(format!("disk-sweep-{}.plan.json", std::process::id()))
}

pub fn make_plan(p: &dyn Platform, a: &PlanArgs) -> Result<Value> {
    let guard = guard(p, &a.target.homes(p), a.target.include_protected);
    let out = a.out.clone().unwrap_or_else(default_plan_path);
    // What the human named is refused with the reason, before any work.
    for named in a
        .project_roots
        .iter()
        .chain(&a.selection.paths)
        .chain([&out])
    {
        guard.enter(named)?;
    }
    let (mut eval, homes) = evaluate(&guard, p, &a.target)?;
    if a.project_merged_only && a.project_roots.is_empty() {
        bail!("project_merged_only needs project_roots (--projects <root>)");
    }
    if a.project_ask_host && a.project_roots.is_empty() {
        bail!("project_ask_host needs project_roots (--projects <root>)");
    }
    // What to list and what counts as unused are two questions.
    let stale_days = outlook::stale_days(a.project_min_idle_days);
    let min_idle_days =
        a.project_min_idle_days
            .unwrap_or(if a.project_merged_only || a.project_ask_host {
                0
            } else {
                STALE_DAYS
            });
    let gh = a.project_ask_host.then(Gh::find);
    let mut excluded = Vec::new();
    let mut bases = HashMap::new();
    for root in &a.project_roots {
        // Do not ask about what cannot be in the plan anyway. What was named need not be old.
        let mut found: Vec<_> = projects::find(&guard.enter(root)?, 6, 0)
            .into_iter()
            .filter(|x| {
                x.idle_days >= min_idle_days || a.selection.paths.contains(&x.candidate.path)
            })
            .filter(|x| plan::eligible(&x.candidate, &a.selection))
            .collect();
        projects::judge(&guard, &mut found, stale_days, gh.as_ref());
        if a.project_merged_only {
            let (merged, rest) = projects::split_merged(found);
            found = merged;
            excluded.extend(rest.iter().map(not_merged_json));
        }
        for x in &found {
            bases.insert(x.candidate.path.clone(), Basis::new(x, stale_days));
        }
        eval.candidates
            .extend(found.into_iter().map(|x| x.candidate));
    }
    excluded.extend(
        eval.candidates
            .iter()
            .filter(|c| plan::eligible(c, &a.selection) && !plan::selected(c, &a.selection))
            .map(left_out_json),
    );
    let mut plan = plan::make_plan(&eval, &a.selection, &homes);
    for i in &mut plan.items {
        i.require_merged = a.project_merged_only && i.rule_id.starts_with("project:");
        i.basis = bases.get(&i.path).cloned();
    }
    std::fs::write(&out, serde_json::to_vec_pretty(&plan)?)?;
    let needs_sudo = plan.items.iter().any(|i| !writable_parent(&i.path));
    let mut cmd = format!(
        "disk-sweep apply --plan {} --yes",
        platform::shell_quote(&out)
    );
    let include = needs_include(p, &guard, &a.target, &out, &plan);
    if include {
        cmd.push_str(INCLUDE_FLAG);
    }
    if needs_sudo {
        cmd = format!("sudo {cmd}");
    }
    let v = json!({
        "plan_file": out,
        "items": plan.items.len(),
        "total": human(plan.total_bytes),
        "total_bytes": plan.total_bytes,
        "paths": plan.items.iter().map(|i| json!({"path": i.path, "size": human(i.bytes), "rule": i.rule_id})).collect::<Vec<_>>(),
        // What the selection covers but the plan leaves out, and why.
        "excluded": excluded,
        "apply_command": cmd,
        "next_step": format!(
            "Show this list to the human. Applying deletes permanently; only run apply after they approve, or let them run apply_command themselves.{}",
            if include { INCLUDE_NOTE } else { "" }
        ),
    });
    Ok(with_left_out(v, &guard))
}

/// Goes with a command that has the flag, for whoever did not ask for it.
const INCLUDE_NOTE: &str = " It has --include-protected, because part of the plan, or git for one of its projects, leads to a location that macOS protects: macOS may show permission dialogs, and what is allowed is allowed for the app that runs disk-sweep and everything else started from it. Tell the human.";

/// Whether `apply` would refuse the plan, or skip part of it, without `--include-protected`.
fn needs_include(
    p: &dyn Platform,
    guard: &Guard,
    t: &TargetArgs,
    plan_file: &Path,
    plan: &Plan,
) -> bool {
    let strict = guard.strict(&plan.homes);
    let is_out = |f: &Path| strict.try_enter(f).is_err();
    // A plan made without protected locations has nothing that contains one.
    let look_inside = !guard.active();
    strict.active()
        && (is_out(plan_file)
            // One pack that is off limits is enough for `apply` to stop.
            || t.rules_dirs(p)
                .last()
                .is_some_and(|d| rules::rule_files(&strict, d).is_err())
            || plan
                .items
                .iter()
                .any(|i| plan::needs_protected(&strict, i, look_inside)))
}

/// The command to apply a plan that was made earlier.
pub fn apply_command(p: &dyn Platform, plan_file: &Path, include_protected: bool) -> String {
    let guard = guard(p, &[], include_protected);
    let read = || -> Option<Plan> { serde_json::from_slice(&guard.read(plan_file).ok()?).ok() };
    // It may have been made with everything included.
    let all = guard.including();
    let include = include_protected
        || guard.try_enter(plan_file).is_err()
        || read()
            .is_some_and(|plan| needs_include(p, &all, &TargetArgs::default(), plan_file, &plan));
    format!(
        "disk-sweep apply --plan {} --yes{}",
        platform::shell_quote(plan_file),
        if include { INCLUDE_FLAG } else { "" }
    )
}

fn writable_parent(p: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let target = p.parent().unwrap_or(p);
    CString::new(target.as_os_str().as_bytes())
        .map(|c| unsafe { libc::access(c.as_ptr(), libc::W_OK) } == 0)
        .unwrap_or(false)
}

pub fn apply(p: &dyn Platform, plan_file: &Path, dry_run: bool, t: &TargetArgs) -> Result<Value> {
    let reader = guard(p, &t.homes, t.include_protected);
    reader.enter(plan_file)?;
    let plan: Plan = serde_json::from_slice(
        &reader
            .read(plan_file)
            .with_context(|| format!("reading {}", plan_file.display()))?,
    )?;
    // Re-evaluate against every home the plan touches, so live rules decide, not the file.
    let mut target = t.clone();
    if target.homes.is_empty() && !target.all_users {
        target.homes = plan.homes.clone();
        if target.homes.is_empty() {
            target.homes = p
                .user_homes()
                .into_iter()
                .filter(|h| plan.items.iter().any(|i| i.path.starts_with(h)))
                .collect();
        }
        if target.homes.is_empty() {
            target.homes.push(p.home());
        }
    }
    let guard = guard(p, &target.homes(p), t.include_protected);
    let (eval, homes) = evaluate(&guard, p, &target)?;
    let root = p
        .data_roots()
        .into_iter()
        .next()
        .unwrap_or_else(|| PathBuf::from("/"));
    let before = p.volume(&root);
    let rep = plan::apply(&guard, &plan, &eval, &homes, dry_run);
    let after = if dry_run { None } else { p.volume(&root) };
    let mut v = serde_json::to_value(&rep)?;
    v["summary"] = json!({
        "removed": human(rep.removed_bytes),
        "free_before": before.as_ref().map(|x| human(x.free_bytes)),
        "free_after": after.as_ref().map(|x| human(x.free_bytes)),
    });
    Ok(with_left_out(v, &guard))
}

pub fn list_rules(p: &dyn Platform, t: &TargetArgs) -> Result<Value> {
    let guard = guard(p, &t.homes, t.include_protected);
    let rules = rules::load_rules(&guard, &t.rules_dirs(p))?;
    Ok(serde_json::to_value(rules)?)
}

/// Starts with the verdict. What else there is to say about the status comes last, and only if
/// something is in the way.
fn item_lines(size: &Value, c: &Value) -> String {
    let text = |v: &Value| v.as_str().unwrap_or("").to_string();
    let o = &c["outlook"];
    let mut s = format!(
        "{:>9}  {:<6}  {}",
        text(size),
        o["verdict"].as_str().unwrap_or("ask"),
        text(&c["path"])
    );
    if let Some(rule) = c["rule_id"].as_str() {
        s.push_str(&format!("  [{rule}]"));
    }
    if let Some(state) = c["status"]["state"].as_str().filter(|s| *s != "unblocked") {
        s.push_str(&format!("  {state}"));
    }
    if let Some(risk) = c["login_risk"].as_str().filter(|r| *r != "none") {
        s.push_str(&format!("  sign-in risk: {risk}"));
    }
    s.push('\n');
    if o.is_object() {
        s.push_str(&format!(
            "{:>9}  {}. {}\n",
            "",
            text(&o["why"]),
            text(&o["if_deleted"])
        ));
    }
    s
}

/// Compact text for humans; JSON stays the primary format.
pub fn render_human(v: &Value) -> String {
    let mut s = String::new();
    // `overview` says so at the top, `scan` at the root of its tree.
    if v["incomplete"] == true || v["root"]["incomplete"] == true {
        s.push_str("INCOMPLETE: time ran out, so the sizes below are lower bounds.\n");
    }
    let left_out = &v["not_measured"];
    // `setup` and `doctor` have no sizes.
    let sizes = v.get("summary").is_some();
    if let Some(n) = left_out["count"].as_u64().filter(|_| sizes) {
        s.push_str(&format!(
            "AT LEAST: {n} location(s) were not measured (macOS protects them), so the sizes below are lower bounds.\n"
        ));
    }
    if let Some(sum) = v.get("summary") {
        s.push_str(&format!(
            "{}\n",
            serde_json::to_string_pretty(sum).unwrap_or_default()
        ));
    }
    if let Some(notes) = v.get("notes").and_then(|n| n.as_object()) {
        for n in notes.values().filter_map(|n| n.as_str()) {
            s.push_str(&format!("note: {n}\n"));
        }
        s.push('\n');
    }
    for key in ["candidates", "artifacts"] {
        if let Some(arr) = v.get(key).and_then(|a| a.as_array()) {
            for outer in arr {
                let c = outer.get("candidate").unwrap_or(outer);
                s.push_str(&item_lines(&outer["size"], c));
            }
        }
    }
    if let Some(arr) = v.get("paths").and_then(|a| a.as_array()) {
        for c in arr {
            s.push_str(&format!(
                "{:>9}  {}\n",
                c["size"].as_str().unwrap_or(""),
                c["path"].as_str().unwrap_or("")
            ));
        }
        if let Some(cmd) = v.get("apply_command").and_then(|x| x.as_str()) {
            s.push_str(&format!("\napply with:\n  {cmd}\n"));
        }
    }
    if let Some(arr) = v.get("excluded").and_then(|a| a.as_array()) {
        if !arr.is_empty() {
            s.push_str("\nleft out:\n");
        }
        for c in arr {
            s.push_str(&format!(
                "{:>9}  {}  ({}{})\n",
                c["size"].as_str().unwrap_or(""),
                c["path"].as_str().unwrap_or(""),
                c["why"].as_str().unwrap_or(""),
                c["git"]["state"]
                    .as_str()
                    .map(|g| format!(": {g}"))
                    .unwrap_or_default(),
            ));
        }
    }
    if let Some(arr) = v.get("local_folders").and_then(|a| a.as_array()) {
        if !arr.is_empty() {
            s.push_str("\nold folders without a remote (yours to decide, never planned):\n");
        }
        for c in arr {
            s.push_str(&item_lines(&c["size"], c));
        }
    }
    if let Some(arr) = v.get("unmeasured").and_then(|a| a.as_array()) {
        if !arr.is_empty() {
            s.push_str(&format!(
                "\n{} unreadable location(s); first ones:\n",
                arr.len()
            ));
            for u in arr.iter().take(8) {
                s.push_str(&format!(
                    "  {}  ({})\n",
                    u["path"].as_str().unwrap_or(""),
                    u["reason"].as_str().unwrap_or("")
                ));
            }
        }
    }
    if let Some(places) = left_out["places"].as_array() {
        s.push_str(&format!(
            "\n{}: {}\n",
            left_out["reason"].as_str().unwrap_or(""),
            places.len()
        ));
        for p in places {
            s.push_str(&format!(
                "  {}  ({}){}\n",
                p["path"].as_str().unwrap_or(""),
                p["what"].as_str().unwrap_or(""),
                p["rule"]
                    .as_str()
                    .map(|r| format!("  [{r}]"))
                    .unwrap_or_default(),
            ));
        }
        s.push_str(&format!(
            "{}\n",
            left_out["how_to_include"].as_str().unwrap_or("")
        ));
    }
    if let Some(arr) = v
        .get("steps")
        .or_else(|| v.get("integrations"))
        .and_then(|a| a.as_array())
    {
        for st in arr {
            s.push_str(&format!(
                "{:<15} {:<6} {:<19} -> {:<8} {}{}\n",
                st["agent"].as_str().unwrap_or(""),
                st["kind"].as_str().unwrap_or(""),
                st["state"].as_str().unwrap_or(""),
                st["action"].as_str().unwrap_or(""),
                st["target"].as_str().unwrap_or(""),
                st.get("result")
                    .and_then(|r| r.as_str())
                    .map(|r| format!("  [{r}]"))
                    .unwrap_or_default(),
            ));
            let shows_command =
                ["manual", "install", "remove"].contains(&st["action"].as_str().unwrap_or(""));
            if let Some(c) = st
                .get("command")
                .and_then(|c| c.as_str())
                .filter(|_| shows_command)
            {
                s.push_str(&format!("{:<15} command: {c}\n", ""));
            }
        }
    }
    for key in ["next_steps"] {
        if let Some(arr) = v.get(key).and_then(|a| a.as_array()) {
            for n in arr {
                s.push_str(&format!("next: {}\n", n.as_str().unwrap_or("")));
            }
        }
    }
    if let Some(n) = v.get("next_step").and_then(|x| x.as_str()) {
        s.push_str(&format!("next: {n}\n"));
    }
    if let Some(arr) = v.get("hints").and_then(|a| a.as_array()) {
        for h in arr {
            s.push_str(&format!("hint: {}\n", h.as_str().unwrap_or("")));
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn human_output_says_when_a_scan_was_cut_short() {
        let d = std::env::temp_dir().join(format!("ds-ops-human-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        for (max_seconds, marked) in [(Some(0), true), (None, false)] {
            let args = ScanArgs {
                path: Some(d.clone()),
                cache: Some("off".into()),
                max_seconds,
                ..Default::default()
            };
            let text = render_human(&scan(&platform::GenericPlatform, &args).unwrap());
            assert_eq!(text.contains("INCOMPLETE"), marked, "{text}");
        }
        assert!(render_human(&json!({"incomplete": true})).contains("INCOMPLETE"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A clean and pushed Rust project in `d/code`, used just now.
    fn recent_project(d: &Path) -> PathBuf {
        let _ = std::fs::remove_dir_all(d);
        let project = d.join("code/a");
        std::fs::create_dir_all(project.join("target/debug")).unwrap();
        std::fs::write(project.join("Cargo.toml"), "").unwrap();
        std::fs::write(project.join(".gitignore"), "target\n").unwrap();
        // Clean and pushed, so only its age decides.
        for args in [
            "init -q -b topic",
            "add .",
            "-c user.name=t -c user.email=t@example.com -c commit.gpgsign=false commit -qm init",
            "remote add origin https://github.com/o/r",
            "update-ref refs/remotes/origin/topic topic",
        ] {
            let ok = Command::new("git")
                .arg("-C")
                .arg(&project)
                .env_remove("GIT_DIR")
                .env_remove("GIT_WORK_TREE")
                .env_remove("GIT_INDEX_FILE")
                .args(args.split(' '))
                .status()
                .unwrap();
            assert!(ok.success(), "{args}");
        }
        project
    }

    #[test]
    fn a_named_project_need_not_be_old() {
        let d = std::env::temp_dir().join(format!("ds-ops-named-{}", std::process::id()));
        let target = recent_project(&d).join("target");
        for (project_min_idle_days, paths, items) in [
            (None, vec![target.clone()], 1),
            (Some(90), vec![target.clone()], 1),
            (None, vec![d.join("code/b/target")], 0),
            (None, vec![], 0),
        ] {
            let plan = make_plan(
                &platform::GenericPlatform,
                &PlanArgs {
                    target: TargetArgs {
                        homes: vec![d.join("home")],
                        ..Default::default()
                    },
                    selection: Selection {
                        paths,
                        ..Default::default()
                    },
                    project_roots: vec![d.join("code")],
                    project_min_idle_days,
                    out: Some(d.join("plan.json")),
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(plan["items"], items, "{plan}");
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn listing_recent_projects_does_not_plan_them() {
        let d = std::env::temp_dir().join(format!("ds-ops-idle-{}", std::process::id()));
        recent_project(&d);
        let listed = projects(
            &platform::GenericPlatform,
            &ProjectArgs {
                root: Some(d.join("code")),
                min_idle_days: Some(0),
                min_mb: Some(0),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(listed["artifacts"][0]["outlook"]["verdict"], "keep");
        for rule_ids in [vec![], vec!["project:rust:target".to_string()]] {
            let plan = make_plan(
                &platform::GenericPlatform,
                &PlanArgs {
                    target: TargetArgs {
                        homes: vec![d.join("home")],
                        ..Default::default()
                    },
                    selection: Selection {
                        rule_ids,
                        ..Default::default()
                    },
                    project_roots: vec![d.join("code")],
                    project_min_idle_days: Some(0),
                    out: Some(d.join("plan.json")),
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(plan["items"], 0, "{plan}");
            assert!(plan["excluded"][0]["why"].is_string(), "{plan}");
        }
        std::fs::remove_dir_all(&d).unwrap();
    }
}
