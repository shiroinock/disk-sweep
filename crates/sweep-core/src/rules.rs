use crate::guard::{Blocked, Guard, Os, TOO_MANY_LINKS};
use crate::model::{Action, Candidate, CandidateStatus, Kind, LoginRisk};
use crate::outlook::{self, Reuse};
use crate::platform::{Platform, Running};
use crate::scan::{days_since, is_link, measure};
use anyhow::{Context, Result};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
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

/// The rule packs in `dir`, in the order they are read. Fails if `dir` or one of them, which may
/// be a link, is off limits: leaving one out could drop a rule that keeps something.
pub fn rule_files(guard: &Guard, dir: &Path) -> Result<Vec<PathBuf>, Blocked> {
    let Ok(rd) = guard.enter(dir)?.read_dir(dir) else {
        return Ok(Vec::new());
    };
    let mut files: Vec<PathBuf> = rd.filter_map(|e| e.ok()).map(|e| e.path()).collect();
    files.retain(|f| f.extension().is_some_and(|e| e == "toml"));
    files.sort();
    for f in &files {
        guard.enter(f)?;
    }
    Ok(files)
}

pub fn load_rules(guard: &Guard, extra_dirs: &[PathBuf]) -> Result<Vec<Rule>> {
    let mut out = Vec::new();
    for (name, src) in BUILTIN {
        out.extend(parse_rules(src, name)?);
    }
    for dir in extra_dirs {
        for f in rule_files(guard, dir)? {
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

/// Splits off the newest of each group: (the older ones, the newest ones).
fn split_latest(paths: Vec<PathBuf>) -> (Vec<PathBuf>, Vec<PathBuf>) {
    use std::collections::BTreeMap;
    let mut groups: BTreeMap<String, Vec<(Vec<u64>, PathBuf)>> = BTreeMap::new();
    for p in paths {
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let (base, ver) = version_key(&name);
        groups.entry(base).or_default().push((ver, p));
    }
    let (mut older, mut newest) = (Vec::new(), Vec::new());
    for (_, mut v) in groups {
        v.sort();
        newest.extend(v.pop().map(|(_, p)| p));
        older.extend(v.into_iter().map(|(_, p)| p));
    }
    (older, newest)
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
    let mut walk = GlobWalk {
        guard,
        parts: Vec::new(),
        todo: Vec::new(),
        blocked,
    };
    walk.run(pattern).unwrap_or_default()
}

/// Does what the `glob` crate (0.3.4) does, which would open every folder on the way, step by
/// step and in the same order, but stops at protected locations. What a pattern matches decides
/// what gets deleted, so it must not find anything else; a test compares the two.
struct GlobWalk<'a> {
    guard: &'a Guard,
    parts: Vec<(&'a str, glob::Pattern)>,
    /// Paths to match with the part of this number, or that matched to the end (`None`).
    todo: Vec<(Found, Option<usize>)>,
    blocked: &'a mut dyn FnMut(Blocked),
}

struct Found {
    path: PathBuf,
    /// Also for links to folders.
    is_dir: bool,
}

fn has_wildcard(part: &str) -> bool {
    part.contains(['*', '?', '['])
}

impl<'a> GlobWalk<'a> {
    /// `None` for patterns that are not valid.
    fn run(&mut self, pattern: &'a str) -> Option<Vec<PathBuf>> {
        glob::Pattern::new(pattern).ok()?;
        // Relative patterns give relative paths, which `apply` refuses.
        let (start, rest) = match pattern.strip_prefix('/') {
            Some(rest) => ("/", rest),
            None => (".", pattern),
        };
        for part in rest.split_terminator('/') {
            self.parts.push((part, glob::Pattern::new(part).ok()?));
        }
        if rest.is_empty() {
            self.parts.push(("", glob::Pattern::default()));
        }
        // A slash at the end asks for folders.
        let only_dirs = pattern.ends_with('/');
        let last = self.parts.len() - 1;
        let mut out = Vec::new();
        if let Some(start) = self.look(start.into(), 0) {
            self.fill(0, &start);
        }
        while let Some((found, at)) = self.todo.pop() {
            let Some(mut at) = at else {
                if found.is_dir || !only_dirs {
                    out.push(found.path);
                }
                continue;
            };
            if self.parts[at].0 == "**" {
                while at < last && self.parts[at + 1].0 == "**" {
                    at += 1;
                }
                if found.is_dir {
                    self.fill(at, &found);
                }
                if at == last {
                    // Folders below, but neither files nor the folder it started from.
                    if found.is_dir {
                        out.push(found.path);
                    }
                    continue;
                }
                at += 1;
            }
            if !self.name_matches(at, &found.path) {
                continue;
            }
            if at < last {
                self.fill(at + 1, &found);
            } else if found.is_dir || !only_dirs {
                out.push(found.path);
            }
        }
        Some(out)
    }

    fn name_matches(&self, part: usize, path: &Path) -> bool {
        let name = path.file_name().and_then(|n| n.to_str());
        name.is_some_and(|n| self.parts[part].1.matches(n))
    }

    /// Reports a location that was left alone, with the names the pattern gives below it.
    fn leave_out(&mut self, path: &Path, next: usize, b: Blocked) {
        let names = self.parts[next.min(self.parts.len())..].iter();
        let names = names.map(|(p, _)| p).take_while(|p| !has_wildcard(p));
        let path = names.fold(path.to_path_buf(), |all, p| all.join(p));
        (self.blocked)(Blocked { path, ..b });
    }

    /// `next`: the first part of the pattern that is about something below `path`.
    fn look(&mut self, path: PathBuf, next: usize) -> Option<Found> {
        match self.guard.try_enter(&path) {
            Ok(_) => {
                let is_dir = std::fs::metadata(&path).is_ok_and(|m| m.is_dir());
                Some(Found { path, is_dir })
            }
            Err(b) if b.place == TOO_MANY_LINKS => Some(Found {
                path,
                is_dir: false,
            }),
            Err(b) => {
                self.leave_out(&path, next, b);
                None
            }
        }
    }

    /// `found` matches everything before part `at`: goes on below it.
    fn fill(&mut self, at: usize, found: &Found) {
        let part = self.parts[at].0;
        let below = |name: &OsStr| {
            if found.path == Path::new(".") {
                PathBuf::from(name)
            } else {
                found.path.join(name)
            }
        };
        if !has_wildcard(part) {
            let Some(next) = self.look(below(part.as_ref()), at + 1) else {
                return;
            };
            let there = match part {
                "." | ".." => found.is_dir,
                // Also a link that leads nowhere.
                _ => std::fs::symlink_metadata(&next.path).is_ok(),
            };
            if there {
                self.advance(at, next);
            }
            return;
        }
        if !found.is_dir {
            return;
        }
        let listed = self.guard.try_enter(&found.path).map(|scope| {
            let entries = scope.read_dir(&found.path);
            (
                entries.and_then(|e| e.collect::<Result<Vec<_>, _>>()),
                scope,
            )
        });
        let (mut entries, scope) = match listed {
            Ok((Ok(entries), scope)) => (entries, scope),
            // Includes network disks, which are only noticed when listing.
            Ok((Err(e), _)) => {
                let b = e.get_ref().and_then(|e| e.downcast_ref::<Blocked>());
                if let Some(b) = b.cloned() {
                    self.leave_out(&found.path, at, b);
                }
                return;
            }
            Err(b) => return self.leave_out(&found.path, at, b),
        };
        // After `**` the next name can be at any depth, so the folder itself is what was left out.
        let next = if part == "**" {
            self.parts.len()
        } else {
            at + 1
        };
        entries.sort_by_key(|e| std::cmp::Reverse(e.file_name()));
        for e in entries {
            let path = below(&e.file_name());
            // Leaves out only what the pattern asks for.
            if part != "**" && !self.name_matches(at, &path) {
                continue;
            }
            let found = match e.file_type() {
                Ok(t) if !t.is_symlink() => match scope.blocked(&e.path()) {
                    None => Some(Found {
                        path,
                        is_dir: t.is_dir(),
                    }),
                    Some(place) => {
                        let b = Blocked {
                            path: path.clone(),
                            place,
                        };
                        self.leave_out(&path, next, b);
                        None
                    }
                },
                _ => self.look(path, next),
            };
            self.todo.extend(found.map(|f| (f, Some(at))));
        }
        if part.starts_with('.') {
            for special in [".", ".."] {
                if self.parts[at].1.matches(special) {
                    let path = found.path.join(special);
                    if let Some(f) = self.look(path, at + 1) {
                        self.advance(at, f);
                    }
                }
            }
        }
    }

    /// `found` matches everything up to part `at`.
    fn advance(&mut self, at: usize, found: Found) {
        if at + 1 == self.parts.len() {
            self.todo.push((found, None));
        } else {
            self.fill(at + 1, &found);
        }
    }
}

/// An existing path that a rule is about.
struct Match {
    path: PathBuf,
    home: PathBuf,
    /// The newest version among those that could be looked at. A newer one may be in what was
    /// left out, and then the rule would be about this one too.
    maybe_latest: bool,
}

/// Expand a rule against every home and return matching existing paths, and those that were not
/// looked at. Nothing is expanded in `closed`, homes that are off limits as a whole; they still
/// count as homes.
fn matches(
    guard: &Guard,
    rule: &Rule,
    homes: &[PathBuf],
    closed: &[&PathBuf],
) -> (Vec<Match>, Vec<Blocked>) {
    let mut all_left_out = Vec::new();
    let excludes: Vec<glob::Pattern> = rule
        .exclude
        .iter()
        .filter_map(|e| glob::Pattern::new(e).ok())
        .collect();
    let mut out = Vec::new();
    for home in homes {
        for pat in &rule.paths {
            if pat.starts_with("~/") {
                if closed.contains(&home) {
                    continue;
                }
            } else if home != &homes[0] {
                continue; // absolute paths are expanded once
            }
            let expanded = expand(pat, home);
            let mut left_out = Vec::new();
            let mut found = expand_glob(guard, &expanded, &mut |b| left_out.push(b));
            found.retain(|p| {
                let name = p
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                !excludes.iter().any(|e| e.matches(&name))
            });
            let mut newest = Vec::new();
            if rule.keep_latest {
                (found, newest) = split_latest(found);
                // Otherwise it is certain that the rule leaves these alone.
                if left_out.is_empty() {
                    newest.clear();
                }
            }
            let found = found.into_iter().map(|p| (p, false));
            let newest = newest.into_iter().map(|p| (p, true));
            out.extend(found.chain(newest).map(|(path, maybe_latest)| Match {
                path,
                home: home.clone(),
                maybe_latest,
            }));
            all_left_out.extend(left_out);
        }
    }
    (out, all_left_out)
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
    let closed: Vec<&PathBuf> = homes.iter().filter(|h| guard.enter(h).is_err()).collect();
    // Rules that keep something in these are not expanded, so keep all of it.
    let mut protected: Vec<PathBuf> = closed.iter().map(|h| (*h).clone()).collect();
    let mut jobs: Vec<(&Rule, Match)> = Vec::new();
    for r in active {
        let (found, left_out) = matches(guard, r, homes, &closed);
        if r.action == Action::Keep {
            // Including what would not be kept if there is a newer version in what was left out.
            protected.extend(found.iter().map(|m| m.path.clone()));
            // Kept, whether or not there is anything.
            protected.extend(left_out.iter().map(|b| b.path.clone()));
        }
        for b in left_out {
            guard.leave_out(&b.path, b.place, Some(&r.id));
        }
        jobs.extend(found.into_iter().map(|m| (r, m)));
    }
    protected.sort();
    protected.dedup();

    let mut candidates: Vec<Candidate> = jobs
        .par_iter()
        .filter_map(|(rule, found)| {
            let Match { path, home, .. } = found;
            let m = measure(&guard.enter(path).ok()?);
            let bytes = m.bytes;
            let shields_protected =
                rule.action == Action::Delete && protected.iter().any(|p| p.starts_with(path));
            let status = if rule.action == Action::Keep || shields_protected {
                CandidateStatus::Protected
            } else if found.maybe_latest {
                // Listed all the same, so that no later rule takes it for its own.
                CandidateStatus::Unreadable {
                    hint: outlook::MAYBE_LATEST.into(),
                }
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
                    CandidateStatus::Unblocked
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

    /// Patterns that end up in `apply`, so nothing but protected locations may make a difference.
    /// Relative ones need a working directory of their own, and so a process.
    #[test]
    fn patterns_match_what_the_glob_crate_matches() {
        const TREE: &str = "DS_TEST_GLOB_TREE";
        let Some(d) = std::env::var_os(TREE).map(PathBuf::from) else {
            use std::os::unix::fs::symlink;
            let d = std::env::temp_dir().canonicalize().unwrap();
            let d = d.join(format!("ds-glob-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            let tree = d.join("home/w");
            for f in [
                "cache/f",
                "cache/sub/f",
                "cache/sub/deep/target/f",
                "cache/.hidden/f",
                "a1/target/f",
                "b2/target",
                "B3/x/target/f",
                ".dot/target/f",
                "build/out",
                "odd [1]/f",
                "file.txt",
                ".profile",
            ] {
                std::fs::create_dir_all(tree.join(f).parent().unwrap()).unwrap();
                std::fs::write(tree.join(f), "").unwrap();
            }
            std::fs::create_dir_all(tree.join("empty")).unwrap();
            for (to, at) in [
                ("cache", "link-dir"),
                ("file.txt", "link-file"),
                ("nowhere", "link-broken"),
                ("../b2", "a1/link-up"),
                ("../../b2", "cache/sub/link-b2"),
            ] {
                symlink(to, tree.join(at)).unwrap();
            }
            std::fs::create_dir_all(d.join("loops/a/b")).unwrap();
            std::fs::write(d.join("loops/a/f"), "").unwrap();
            symlink("..", d.join("loops/a/up")).unwrap();
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["patterns_match_what_the_glob_crate_matches", "--nocapture"])
                .env(TREE, &d)
                .current_dir(&tree)
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
            assert!(String::from_utf8_lossy(&out.stdout).contains("1 passed"));
            std::fs::remove_dir_all(&d).unwrap();
            return;
        };
        let guard = Guard::new(Os::MacOs, &d.join("home"), &[], false);
        assert!(guard.active());
        let mut matched = 0;
        let mut compare = |pattern: &str| {
            let expected: Vec<PathBuf> = glob::glob(pattern)
                .map(|g| g.filter_map(|r| r.ok()).collect())
                .unwrap_or_default();
            let mut left_out = |b: Blocked| panic!("{pattern}: {b}");
            let got = expand_glob(&guard, pattern, &mut left_out);
            // As text: paths that differ in a slash at the end are equal.
            let text = |v: &[PathBuf]| {
                v.iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
            };
            assert_eq!(text(&got), text(&expected), "{pattern}");
            matched += usize::from(!got.is_empty());
        };
        let patterns = [
            "*",
            "**",
            "***",
            "",
            ".",
            "..",
            "./",
            "./*",
            "../w/*",
            ".*",
            "..*",
            ".*/*",
            ".?",
            ".*/f",
            "[.]*",
            "**/",
            "**/*",
            "**/f",
            "**/target",
            "**/target/",
            "**/target/**",
            "**/**",
            "**/**/f",
            "cache",
            "cache/",
            "cache//f",
            "cache/./f",
            "cache/../a1",
            "cache/*",
            "cache/*/",
            "cache/**",
            "cache/**/",
            "cache/**/*",
            "cache/**/f",
            "cache/**/deep/*",
            "cache/**/deep/**/f",
            "cache/*/f",
            "cache/.*",
            "cache/.",
            "cache/**/.",
            "cache/**/..",
            "*/target",
            "*/target/",
            "*/*/target",
            "*/",
            "*/*",
            "*/.",
            "*/..",
            "[a-z]*",
            "[a-z][0-9]",
            "[!a-z]*",
            "[A-Z]?/x",
            "?1",
            "??",
            "a?/target/f",
            "[a-",
            "a**",
            "**a",
            "a/**b",
            "missing",
            "missing/*",
            "missing/**",
            "*/missing",
            "file.txt",
            "file.txt/",
            "file.txt/*",
            "file.txt/**",
            "*.txt",
            "*.txt/",
            "link-*",
            "link-*/",
            "link-*/*",
            "link-*/**",
            "link-dir",
            "link-dir/",
            "link-dir/**",
            "link-dir/**/f",
            "link-broken",
            "link-broken/",
            "link-file",
            "link-file/",
            "link-file/*",
            "odd [[]1]/*",
            "odd*/*",
            "empty/*",
            "empty/**",
            "empty",
            ".profile",
            ".dot/**",
            "b2/*",
            "build",
        ];
        for p in patterns {
            compare(p);
            compare(&format!("{}/{p}", d.join("home/w").display()));
        }
        // Links in a circle, up to where the system gives up.
        for p in [
            "loops/**",
            "loops/**/f",
            "loops/**/*",
            "loops/a/up/a/*",
            "loops/**/up/",
        ] {
            compare(&format!("{}/{p}", d.display()));
        }
        compare("/");
        compare("//");
        assert!(matched > 120, "{matched}");
    }

    #[test]
    fn patterns_stop_at_protected_locations() {
        use std::os::unix::fs::symlink;
        let d = std::env::temp_dir().canonicalize().unwrap();
        let d = d.join(format!("ds-glob-stop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        for dir in ["Documents/target/x", "code/a/target/x", "elsewhere/target"] {
            std::fs::create_dir_all(d.join(dir)).unwrap();
        }
        symlink(d.join("Documents"), d.join("code/docs")).unwrap();
        symlink(d.join("elsewhere"), d.join("code/more")).unwrap();
        let guard = Guard::new(Os::MacOs, &d, &[], false);
        let expand = |pattern: &str| {
            let name = |p: &Path| p.strip_prefix(&d).unwrap().display().to_string();
            let mut left_out = Vec::new();
            let mut stop = |b: Blocked| left_out.push(name(&b.path));
            let found = expand_glob(&guard, &d.join(pattern).display().to_string(), &mut stop);
            let mut found: Vec<String> = found.iter().map(|p| name(p)).collect();
            found.sort();
            left_out.sort();
            (found, left_out)
        };
        let all = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        for (pattern, found, left_out) in [
            (
                "**/target",
                &["code/a/target", "code/more/target", "elsewhere/target"][..],
                &["Documents", "code/docs"][..],
            ),
            (
                "code/*/target",
                &["code/a/target", "code/more/target"],
                &["code/docs/target"],
            ),
            ("Documents/target/x", &[], &["Documents/target/x"]),
            ("Documents/*/x", &[], &["Documents"]),
            ("code/a*", &["code/a"], &[]),
            ("[a-z]*", &["code", "elsewhere"], &[]),
        ] {
            assert_eq!(expand(pattern), (all(found), all(left_out)), "{pattern}");
        }
        std::fs::remove_dir_all(&d).unwrap();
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
        let mut dropped: Vec<String> = split_latest(v)
            .0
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
