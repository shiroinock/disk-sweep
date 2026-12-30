use crate::guard::{Blocked, Guard, Os};
use crate::model::{Action, Candidate, CandidateStatus, Kind, LoginRisk};
use crate::outlook::{self, Reuse};
use crate::platform::{Platform, Running};
use crate::scan::{days_since, is_link, measure};
use anyhow::{Context, Result};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Built-in rule packs, embedded at compile time.
pub const BUILTIN: &[(&str, &str)] = &[
    ("protect", include_str!("../../../rules/protect.toml")),
    ("browsers", include_str!("../../../rules/browsers.toml")),
    ("dev-tools", include_str!("../../../rules/dev-tools.toml")),
    (
        "package-managers",
        include_str!("../../../rules/package-managers.toml"),
    ),
    (
        "virtualization",
        include_str!("../../../rules/virtualization.toml"),
    ),
    ("macos", include_str!("../../../rules/macos.toml")),
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    pub title: String,
    /// Paths or globs. A leading `~` expands to each target home.
    pub paths: Vec<String>,
    pub kind: Kind,
    pub login_risk: LoginRisk,
    #[serde(default)]
    pub regenerable: bool,
    pub action: Action,
    /// Empty means every platform. Values: "macos", "linux".
    #[serde(default)]
    pub platforms: Vec<String>,
    /// Bundle IDs (macOS) or app IDs. If one is running the candidate is blocked.
    #[serde(default)]
    pub blocked_by_apps: Vec<String>,
    /// Substrings of running executable paths that block the candidate.
    #[serde(default)]
    pub blocked_by_process: Vec<String>,
    /// Glob patterns (matched against the file name) to leave out.
    #[serde(default)]
    pub exclude: Vec<String>,
    /// Among matches that differ only by a trailing version number, keep the newest.
    #[serde(default)]
    pub keep_latest: bool,
    /// "unlikely" for leftovers that nothing uses again, however recent they are.
    #[serde(default)]
    pub reuse: Reuse,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Deserialize)]
struct RuleFile {
    #[serde(rename = "rule", default)]
    rules: Vec<Rule>,
}

pub fn parse_rules(src: &str, origin: &str) -> Result<Vec<Rule>> {
    let f: RuleFile = toml::from_str(src).with_context(|| format!("parsing rule pack {origin}"))?;
    Ok(f.rules)
}

pub fn load_rules(guard: &Guard, extra_dirs: &[PathBuf]) -> Result<Vec<Rule>> {
    let mut out = Vec::new();
    for (name, src) in BUILTIN {
        out.extend(parse_rules(src, name)?);
    }
    for dir in extra_dirs {
        let Ok(rd) = guard.enter(dir)?.read_dir(dir) else {
            continue;
        };
        let mut files: Vec<PathBuf> = rd.filter_map(|e| e.ok()).map(|e| e.path()).collect();
        files.sort();
        for f in files
            .into_iter()
            .filter(|f| f.extension().map(|e| e == "toml").unwrap_or(false))
        {
            guard.enter(&f)?;
            let src = guard.read_to_string(&f)?;
            out.extend(parse_rules(&src, &f.to_string_lossy())?);
        }
    }
    Ok(out)
}

fn os_name(os: Os) -> &'static str {
    match os {
        Os::MacOs => "macos",
        Os::Other => "linux",
    }
}

fn expand(pattern: &str, home: &Path) -> String {
    if let Some(rest) = pattern.strip_prefix("~/") {
        format!("{}/{}", home.display(), rest)
    } else {
        pattern.to_string()
    }
}

/// Split "chromium-1194" into ("chromium", [1194]) so versions compare numerically.
fn version_key(name: &str) -> (String, Vec<u64>) {
    let idx = name
        .char_indices()
        .rev()
        .take_while(|(_, c)| c.is_ascii_digit() || *c == '.' || *c == '-' || *c == '_')
        .last()
        .map(|(i, _)| i)
        .unwrap_or(name.len());
    let (base, ver) = name.split_at(idx);
    let nums = ver
        .split(|c: char| !c.is_ascii_digit())
        .filter(|s| !s.is_empty())
        .filter_map(|s| s.parse().ok())
        .collect();
    (base.to_string(), nums)
}

fn drop_latest(mut paths: Vec<PathBuf>) -> Vec<PathBuf> {
    use std::collections::BTreeMap;
    let mut groups: BTreeMap<String, Vec<(Vec<u64>, PathBuf)>> = BTreeMap::new();
    for p in paths.drain(..) {
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let (base, ver) = version_key(&name);
        groups.entry(base).or_default().push((ver, p));
    }
    let mut out = Vec::new();
    for (_, mut v) in groups {
        v.sort();
        v.pop();
        out.extend(v.into_iter().map(|(_, p)| p));
    }
    out
}

/// Existing paths for a pattern without `~`. `blocked` gets those that were not looked at.
fn expand_glob(guard: &Guard, pattern: &str, blocked: &mut dyn FnMut(Blocked)) -> Vec<PathBuf> {
    if !guard.active() {
        // Nothing is off limits.
        #[allow(clippy::disallowed_methods)]
        return glob::glob(pattern)
            .map(|g| g.filter_map(|r| r.ok()).collect())
            .unwrap_or_default();
    }
    let parts: Vec<&str> = pattern.split('/').filter(|p| !p.is_empty()).collect();
    let mut out = Vec::new();
    let start = if pattern.starts_with('/') {
        PathBuf::from("/")
    } else {
        std::env::current_dir().unwrap_or_default()
    };
    walk_pattern(guard, &start, &parts, blocked, &mut out);
    out.sort();
    out.dedup();
    out
}

/// Like `glob`, which would open every folder on the way, but stops at protected ones.
fn walk_pattern(
    guard: &Guard,
    at: &Path,
    rest: &[&str],
    blocked: &mut dyn FnMut(Blocked),
    out: &mut Vec<PathBuf>,
) {
    let whole = || rest.iter().fold(at.to_path_buf(), |p, r| p.join(r));
    let Some((first, rest_after)) = rest.split_first() else {
        match guard.try_enter(at) {
            Ok(_) if std::fs::metadata(at).is_ok() => out.push(at.to_path_buf()),
            Ok(_) => {}
            Err(b) => blocked(Blocked {
                path: at.to_path_buf(),
                ..b
            }),
        }
        return;
    };
    if !first.contains(['*', '?', '[']) {
        return walk_pattern(guard, &at.join(first), rest_after, blocked, out);
    }
    let scope = match guard.try_enter(at) {
        Ok(s) => s,
        Err(b) => return blocked(Blocked { path: whole(), ..b }),
    };
    let Ok(pattern) = glob::Pattern::new(first) else {
        return;
    };
    if *first == "**" {
        walk_pattern(guard, at, rest_after, blocked, out);
    }
    for e in scope.read_dir(at).into_iter().flatten().flatten() {
        if *first == "**" {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                walk_pattern(guard, &e.path(), rest, blocked, out);
            }
        } else if pattern.matches(&e.file_name().to_string_lossy()) {
            walk_pattern(guard, &e.path(), rest_after, blocked, out);
        }
    }
}

/// Expand every rule against every home and return matching existing paths, and those that
/// were not looked at.
pub fn matches(
    guard: &Guard,
    rule: &Rule,
    homes: &[PathBuf],
) -> (Vec<(PathBuf, PathBuf)>, Vec<Blocked>) {
    let mut left_out = Vec::new();
    let excludes: Vec<glob::Pattern> = rule
        .exclude
        .iter()
        .filter_map(|e| glob::Pattern::new(e).ok())
        .collect();
    let mut out = Vec::new();
    for home in homes {
        for pat in &rule.paths {
            if !pat.starts_with("~/") && home != &homes[0] {
                continue; // absolute paths are expanded once
            }
            let expanded = expand(pat, home);
            let mut found = expand_glob(guard, &expanded, &mut |b| left_out.push(b));
            found.retain(|p| {
                let name = p
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                !excludes.iter().any(|e| e.matches(&name))
            });
            if rule.keep_latest {
                found = drop_latest(found);
            }
            out.extend(found.into_iter().map(|p| (p, home.clone())));
        }
    }
    (out, left_out)
}

pub struct Evaluation {
    pub candidates: Vec<Candidate>,
    /// Paths that must never be removed, even inside a delete-contents target.
    pub protected: Vec<PathBuf>,
}

pub fn evaluate(
    guard: &Guard,
    rules: &[Rule],
    homes: &[PathBuf],
    platform: &dyn Platform,
    running: &Running,
) -> Evaluation {
    let os = os_name(platform.os());
    let active: Vec<&Rule> = rules
        .iter()
        .filter(|r| r.platforms.is_empty() || r.platforms.iter().any(|p| p == os))
        .collect();

    // Homes that are off limits as a whole are one entry each, not one per rule.
    let homes: Vec<PathBuf> = homes
        .iter()
        .filter(|h| guard.enter(h).is_ok())
        .cloned()
        .collect();
    // Rules without `~` do not need a home.
    let no_home = [PathBuf::from("/")];
    let mut protected: Vec<PathBuf> = Vec::new();
    let mut jobs: Vec<(&Rule, PathBuf, PathBuf)> = Vec::new();
    for r in active {
        let (found, left_out) = if homes.is_empty() {
            let mut r = r.clone();
            r.paths.retain(|p| !p.starts_with("~/"));
            matches(guard, &r, &no_home)
        } else {
            matches(guard, r, &homes)
        };
        if r.action == Action::Keep {
            protected.extend(found.iter().map(|(p, _)| p.clone()));
            // Kept, whether or not there is anything.
            protected.extend(left_out.iter().map(|b| b.path.clone()));
        }
        for b in left_out {
            guard.leave_out(&b.path, b.place, Some(&r.id));
        }
        jobs.extend(found.into_iter().map(|(p, h)| (r, p, h)));
    }
    protected.sort();
    protected.dedup();

    let mut candidates: Vec<Candidate> = jobs
        .par_iter()
        .filter_map(|(rule, path, home)| {
            let m = measure(&guard.enter(path).ok()?);
            let bytes = m.bytes;
            let shields_protected =
                rule.action == Action::Delete && protected.iter().any(|p| p.starts_with(path));
            let status = if rule.action == Action::Keep || shields_protected {
                CandidateStatus::Protected
            } else if m.protected {
                CandidateStatus::Unreadable {
                    hint: outlook::PROTECTED.into(),
                }
            } else if let Some(reason) = m.denied.filter(|_| bytes == 0) {
                CandidateStatus::Unreadable {
                    hint: platform.deny_hint(path, reason).0,
                }
            } else {
                let apps = running.matches(&rule.blocked_by_apps, &rule.blocked_by_process);
                if apps.is_empty() {
                    CandidateStatus::Ready
                } else {
                    CandidateStatus::BlockedRunning { apps }
                }
            };
            let mut c = Candidate {
                rule_id: rule.id.clone(),
                title: rule.title.clone(),
                path: path.clone(),
                bytes,
                kind: rule.kind,
                login_risk: rule.login_risk,
                regenerable: rule.regenerable,
                action: rule.action,
                status,
                note: rule.note.clone(),
                outlook: None,
                home: home.clone(),
            };
            let unmeasured = if is_link(path) {
                Some(outlook::IS_LINK)
            } else if m.other_filesystem {
                Some(outlook::OTHER_FILESYSTEM)
            } else {
                m.denied.map(|_| outlook::UNREADABLE)
            };
            let unused_days = m.last_used.map(days_since);
            c.outlook = Some(outlook::for_cache(&c, rule.reuse, unmeasured, unused_days));
            Some(c)
        })
        .collect();

    // A path matched by several rules: keep the first (most specific packs come first).
    let mut seen = std::collections::HashSet::new();
    candidates.retain(|c| seen.insert(c.path.clone()));
    candidates.sort_by_key(|x| std::cmp::Reverse(x.bytes));
    Evaluation {
        candidates,
        protected,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::tests::open_guard;

    #[test]
    fn builtin_rules_parse() {
        let rules = load_rules(open_guard(), &[]).unwrap();
        assert!(rules.len() > 10);
        let mut ids: Vec<_> = rules.iter().map(|r| &r.id).collect();
        let n = ids.len();
        ids.sort();
        ids.dedup();
        assert_eq!(n, ids.len(), "rule ids must be unique");
    }

    #[test]
    fn leftovers_that_were_not_all_measured_are_for_the_human() {
        use crate::outlook::{Verdict, IS_LINK, OTHER_FILESYSTEM, UNREADABLE};
        use std::os::unix::fs::PermissionsExt;
        let home = std::env::temp_dir().join(format!("ds-rules-left-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        let cache = home.join("c/x");
        std::fs::create_dir_all(cache.join("part")).unwrap();
        std::fs::write(cache.join("f"), "x").unwrap();
        let rule = r#"
            [[rule]]
            id = "left"
            title = "t"
            paths = ["~/c/*"]
            kind = "cache"
            login_risk = "none"
            regenerable = true
            action = "delete-contents"
            reuse = "unlikely"
        "#;
        let rules = parse_rules(rule, "test").unwrap();
        let outlook = || {
            let platform = &crate::platform::GenericPlatform;
            let homes = [home.clone()];
            let mut eval = evaluate(open_guard(), &rules, &homes, platform, &Running::default());
            assert_eq!(eval.candidates.len(), 1);
            let o = eval.candidates.remove(0).outlook.unwrap();
            (o.verdict, o.why)
        };
        let ask = |why: &str| (Verdict::Ask, why.to_string());
        assert_eq!(outlook().0, Verdict::Delete);

        if !crate::platform::is_root() {
            let mode = |m| {
                let m = PermissionsExt::from_mode(m);
                std::fs::set_permissions(cache.join("part"), m).unwrap()
            };
            mode(0o000);
            assert_eq!(outlook(), ask(UNREADABLE));
            mode(0o755);
        }
        if let Some(_mounted) = crate::scan::tests::Mounted::on(&cache.join("part")) {
            assert_eq!(outlook(), ask(OTHER_FILESYSTEM));
        }
        std::fs::rename(&cache, home.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink(home.join("elsewhere"), &cache).unwrap();
        assert_eq!(outlook(), ask(IS_LINK));
        std::fs::remove_dir_all(&home).unwrap();
    }

    #[test]
    fn keep_latest_keeps_newest_per_group() {
        let v = vec![
            "/c/chromium-1179",
            "/c/chromium-1194",
            "/c/chromium-1181",
            "/c/webkit-2182",
            "/c/webkit-2215",
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect();
        let mut dropped: Vec<String> = drop_latest(v)
            .into_iter()
            .map(|p| p.display().to_string())
            .collect();
        dropped.sort();
        assert_eq!(
            dropped,
            ["/c/chromium-1179", "/c/chromium-1181", "/c/webkit-2182"]
        );
    }

    #[test]
    fn version_key_splits_suffix() {
        assert_eq!(
            version_key("chromium_headless_shell-1187"),
            ("chromium_headless_shell".into(), vec![1187])
        );
        assert_eq!(version_key("v12.20.0"), ("v".into(), vec![12, 20, 0]));
    }
}
