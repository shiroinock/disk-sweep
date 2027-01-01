//! What the output says must not read as "safe to delete" when it only means "nothing is in
//! the way". Runs the binary on a made-up home.

// Tests only open what they made themselves.
#![allow(clippy::disallowed_methods)]

use serde_json::Value;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

// No rule here has `blocked_by_process`, so what else runs on the machine does not matter.
const CACHE: (&str, &str) = ("pip-cache", ".cache/pip");
const PROTECTED: (&str, &str) = (
    "protect-chrome-devtools-mcp-profile",
    ".cache/chrome-devtools-mcp",
);
const SIGN_IN: (&str, &str) = ("sign-in-cache", ".cache/sign-in");
const SIGN_IN_RULE: &str = r#"
[[rule]]
id = "sign-in-cache"
title = "Cache with a sign-in"
paths = ["~/.cache/sign-in"]
kind = "cache"
login_risk = "possible"
regenerable = true
action = "delete"
"#;
const PROJECT_RULE: &str = "project:rust:target";

struct Fixture {
    dir: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Fixture {
    fn new(name: &str) -> Self {
        // macOS has a link above its temporary folder.
        let tmp = std::env::temp_dir().canonicalize().unwrap();
        let dir = tmp.join(format!("ds-wording-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        for d in ["home", "config", "index", "tmp", "code"] {
            fs::create_dir_all(dir.join(d)).unwrap();
        }
        Self { dir }
    }

    /// One cache of each sort: to keep, protected, and one that may hold a sign-in.
    fn with_caches(name: &str) -> Self {
        let f = Self::new(name);
        for (_, path) in [CACHE, PROTECTED, SIGN_IN] {
            write(&f.home(path).join("data"), &[b'x'; 5000]);
        }
        let rules = f.dir.join("config/disk-sweep/rules/test.toml");
        write(&rules, SIGN_IN_RULE.as_bytes());
        f
    }

    fn home(&self, path: &str) -> PathBuf {
        self.dir.join("home").join(path)
    }

    fn root(&self) -> String {
        self.dir.join("code").to_str().unwrap().into()
    }

    /// A program that sees neither the real home nor the git variables of the caller.
    fn command(&self, program: &str) -> Command {
        let mut c = Command::new(program);
        c.env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", self.dir.join("home"))
            .env("XDG_CONFIG_HOME", self.dir.join("config"))
            .env("DISK_SWEEP_CACHE_DIR", self.dir.join("index"))
            .env("TMPDIR", self.dir.join("tmp"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .current_dir(&self.dir);
        c
    }

    fn run(&self, args: &[&str]) -> String {
        let out = self
            .command(env!("CARGO_BIN_EXE_disk-sweep"))
            .args(args)
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "setup: {args:?}: {err}");
        String::from_utf8(out.stdout).unwrap()
    }

    fn json(&self, args: &[&str]) -> Value {
        serde_json::from_str(&self.run(args)).unwrap()
    }

    fn candidates(&self) -> Value {
        self.json(&["candidates", "--min-mb", "0"])
    }

    fn projects(&self) -> Value {
        self.json(&["projects", &self.root(), "--min-mb", "0"])
    }

    /// A clean and pushed Rust project, last changed `days` ago. Its build output counts as
    /// used today: nothing can set back when a file's inode changed.
    fn project(&self, name: &str, days: u64, remote: bool) -> PathBuf {
        let project = self.dir.join("code").join(name);
        write(&project.join("target/debug/out"), &[b'x'; 5000]);
        write(&project.join("Cargo.toml"), b"");
        write(&project.join(".gitignore"), b"target\n");
        let mut steps = vec![
            "init -q -b topic",
            "add .",
            "-c user.name=t -c user.email=t@example.com -c commit.gpgsign=false commit -qm init",
        ];
        if remote {
            steps.push("remote add origin https://github.com/o/r");
            steps.push("update-ref refs/remotes/origin/topic topic");
        }
        for args in steps {
            let mut git = self.command("git");
            git.arg("-C").arg(&project).args(args.split(' '));
            assert!(git.status().unwrap().success(), "setup: git {args}");
        }
        let then = SystemTime::now() - Duration::from_secs(days * 86400);
        let top = fs::read_dir(&project).unwrap().map(|e| e.unwrap().path());
        for path in top
            .filter(|p| !p.ends_with("target"))
            .chain(["index", "HEAD"].map(|f| project.join(".git").join(f)))
        {
            File::open(path).unwrap().set_modified(then).unwrap();
        }
        project.join("target")
    }
}

fn write(path: &Path, data: &[u8]) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, data).unwrap();
}

/// The listed item at `path`.
fn item<'a>(v: &'a Value, list: &str, path: &Path) -> &'a Value {
    let mut items = v[list].as_array().unwrap().iter();
    let found = items.find(|c| c["path"] == path.to_str().unwrap());
    found.unwrap_or_else(|| panic!("setup: {} is not listed: {v}", path.display()))
}

fn why(v: &Value, path: &Path) -> String {
    let why = &item(v, "artifacts", path)["outlook"]["why"];
    why.as_str().unwrap().into()
}

fn words(line: &str) -> Vec<&str> {
    line.split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|w| !w.is_empty())
        .collect()
}

/// Checks the lines of one item, and that its first line also has the words in `extra`.
fn check_lines(text: &str, item: &Value, extra: &[&str]) {
    let field = |v: &Value| v.as_str().unwrap().to_string();
    let (size, path) = (field(&item["size"]), field(&item["path"]));
    let verdict = field(&item["outlook"]["verdict"]);
    let rule = format!("[{}]", field(&item["rule_id"]));
    let mut lines = text.lines();
    let first = lines
        .find(|l| l.contains(&path) && l.contains(&rule))
        .unwrap_or_else(|| panic!("no line has both {path} and {rule}:\n{text}"));
    let start = format!("{size} {verdict} ");
    let spaced = first.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        spaced.starts_with(&start),
        "the line of an item starts with its size and verdict, `{start}`: {first}"
    );
    assert!(
        first.find(&path) < first.find(&rule),
        "the path comes before the rule: {first}"
    );
    if extra.is_empty() {
        assert_eq!(spaced, format!("{start}{path} {rule}"));
    }
    let rest = first.replace(&path, "").replace(&rule, "");
    for word in extra {
        assert!(words(&rest).contains(word), "`{word}` is missing: {first}");
    }
    for line in [&rest, lines.next().unwrap_or("")] {
        for word in ["ready", "unblocked"] {
            assert!(!words(line).contains(&word), "`{word}` is shown: {line}");
        }
    }
}

/// Checks that `v["notes"]` has these keys, and only texts.
fn check_notes(v: &Value, keys: &[&str]) {
    let notes = v["notes"]
        .as_object()
        .unwrap_or_else(|| panic!("`notes` is not an object at the top level: {v}"));
    for (key, note) in notes {
        let text = note.as_str().unwrap_or("").trim();
        assert!(!text.is_empty(), "notes.{key} is not a text: {note}");
    }
    for key in keys {
        assert!(
            notes.contains_key(*key),
            "notes.{key} is missing: {notes:?}"
        );
    }
    for word in ["delete", "--rule", "--path"] {
        let verdict = notes["verdict"].as_str().unwrap();
        assert!(verdict.contains(word), "no `{word}` in: {verdict}");
    }
}

fn note<'a>(v: &'a Value, key: &str) -> &'a str {
    v["notes"][key]
        .as_str()
        .unwrap_or_else(|| panic!("notes.{key} is missing: {v}"))
}

#[test]
fn candidates_that_nothing_blocks_are_unblocked() {
    let f = Fixture::with_caches("state-candidates");
    let v = f.candidates();
    for (_, path) in [CACHE, SIGN_IN] {
        let c = item(&v, "candidates", &f.home(path));
        assert_eq!(c["status"]["state"], "unblocked", "{c}");
    }
}

#[test]
fn projects_that_nothing_blocks_are_unblocked() {
    let f = Fixture::new("state-projects");
    let target = f.project("a", 40, true);
    let v = f.projects();
    let a = item(&v, "artifacts", &target);
    assert_eq!(a["status"]["state"], "unblocked", "{a}");
}

#[test]
fn other_states_keep_their_names() {
    let f = Fixture::with_caches("state-others");
    let v = f.candidates();
    let c = item(&v, "candidates", &f.home(PROTECTED.1));
    assert_eq!(c["status"]["state"], "protected", "{c}");

    let target = f.project("a", 40, true);
    let lock = File::create(target.join("debug/.cargo-lock")).unwrap();
    lock.lock().unwrap();
    let v = f.projects();
    let a = item(&v, "artifacts", &target);
    assert_eq!(a["status"]["state"], "blocked_running", "{a}");
}

#[test]
fn candidates_summary_starts_with_the_outlook() {
    let f = Fixture::with_caches("summary-candidates");
    let v = f.candidates();
    let summary = v["summary"].as_object().unwrap();
    assert_eq!(summary.keys().next().unwrap(), "by_outlook", "{summary:?}");
    assert!(!summary.contains_key("safe_ready"), "{summary:?}");
    // Neither what is protected nor what may sign someone out.
    let size = &item(&v, "candidates", &f.home(CACHE.1))["size"];
    assert_eq!(
        summary.get("rebuildable_unblocked"),
        Some(size),
        "{summary:?}"
    );
}

#[test]
fn projects_summary_starts_with_the_outlook() {
    let f = Fixture::new("summary-projects");
    let free = f.project("a", 40, true);
    let busy = f.project("b", 40, true);
    let lock = File::create(busy.join("debug/.cargo-lock")).unwrap();
    lock.lock().unwrap();
    let v = f.projects();
    let summary = v["summary"].as_object().unwrap();
    assert_eq!(summary.keys().next().unwrap(), "by_outlook", "{summary:?}");
    for old in ["total", "count"] {
        assert!(!summary.contains_key(old), "`{old}` is left: {summary:?}");
    }
    let size = &item(&v, "artifacts", &free)["size"];
    assert_eq!(summary.get("unblocked"), Some(size), "{summary:?}");
    assert_eq!(v["summary"]["unblocked_count"], 1, "{summary:?}");
}

#[test]
fn candidates_explain_their_fields() {
    let f = Fixture::with_caches("notes-candidates");
    check_notes(&f.candidates(), &["verdict", "state"]);
}

#[test]
fn projects_explain_their_fields() {
    let f = Fixture::new("notes-projects");
    f.project("a", 40, true);
    let keys = ["verdict", "state", "idle_days", "artifact_unused_days"];
    check_notes(&f.projects(), &keys);
}

#[test]
fn projects_say_which_days_they_mean() {
    let f = Fixture::new("why");
    let cases = [
        ("a", 40, true, "40 days ago"),
        ("b", 1, true, "1 day ago"),
        ("c", 0, true, "today"),
        // Days are also part of the reason next to something else.
        ("d", 40, false, "40 days ago"),
    ]
    .map(|(name, days, remote, changed)| (f.project(name, days, remote), changed));
    let v = f.projects();
    for (target, changed) in cases {
        let why = why(&v, &target);
        let want = format!("build output last used today, project last changed {changed}");
        assert!(why.contains(&want), "`{want}` is not in `{why}`");
        assert!(!why.starts_with("last used"), "{why}");
    }
}

#[test]
fn human_candidates_lead_with_the_verdict() {
    let f = Fixture::with_caches("human-candidates");
    let v = f.candidates();
    let text = f.run(&["candidates", "--min-mb", "0", "--human"]);
    for ((_, path), extra) in [
        (CACHE, &[][..]),
        (PROTECTED, &["protected", "high"]),
        (SIGN_IN, &["possible"]),
    ] {
        check_lines(&text, item(&v, "candidates", &f.home(path)), extra);
    }
}

#[test]
fn human_projects_lead_with_the_verdict() {
    let f = Fixture::new("human-projects");
    let free = f.project("a", 40, true);
    let busy = f.project("b", 40, true);
    let lock = File::create(busy.join("debug/.cargo-lock")).unwrap();
    lock.lock().unwrap();
    let v = f.projects();
    let text = f.run(&["projects", &f.root(), "--min-mb", "0", "--human"]);
    check_lines(&text, item(&v, "artifacts", &free), &[]);
    check_lines(&text, item(&v, "artifacts", &busy), &["blocked_running"]);
}

#[test]
fn human_candidates_explain_the_verdict_first() {
    let f = Fixture::with_caches("human-notes-candidates");
    let v = f.candidates();
    let text = f.run(&["candidates", "--min-mb", "0", "--human"]);
    let at = text.find(note(&v, "verdict"));
    assert!(at.is_some(), "notes.verdict is not shown:\n{text}");
    for (rule, _) in [CACHE, PROTECTED, SIGN_IN] {
        let line = text.find(&format!("[{rule}]")).unwrap();
        assert!(at.unwrap() < line, "notes.verdict is below {rule}:\n{text}");
    }
}

#[test]
fn human_projects_explain_the_verdict_and_the_days() {
    let f = Fixture::new("human-notes-projects");
    f.project("a", 40, true);
    let v = f.projects();
    let text = f.run(&["projects", &f.root(), "--min-mb", "0", "--human"]);
    for key in ["verdict", "idle_days", "artifact_unused_days"] {
        let shown = text.contains(note(&v, key));
        assert!(shown, "notes.{key} is not shown:\n{text}");
    }
    let line = text.find(&format!("[{PROJECT_RULE}]")).unwrap();
    assert!(
        text.find(note(&v, "verdict")).unwrap() < line,
        "notes.verdict is below the items:\n{text}"
    );
}

#[test]
fn an_old_project_with_output_in_use_is_listed_but_not_planned() {
    let f = Fixture::new("judgement");
    let target = f.project("a", 40, true);
    let (root, plan) = (f.root(), f.dir.join("plan.json"));
    let v = f.json(&["projects", &root, "--min-mb", "0", "--min-idle-days", "14"]);
    let a = item(&v, "artifacts", &target);
    assert_eq!(a["outlook"]["verdict"], "keep", "{a}");
    assert_eq!(a["idle_days"], 40, "{a}");
    assert_eq!(a["artifact_unused_days"], 0, "{a}");

    let plan = plan.to_str().unwrap();
    let v = f.json(&["plan", "--projects", &root, "--plan-file", plan]);
    assert_eq!(v["items"], 0, "{v}");
    // It was considered, and left out because of its outlook.
    item(&v, "excluded", &target);
}
