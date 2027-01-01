//! No entry point opens a location that macOS protects, unless the human asked for it.
//!
//! Runs the rules of macOS on a made-up home. On Linux the kernel reports every folder that is
//! opened, whoever opens it, so this also covers `git` and code that forgot the guard.

use crate::{mcp, ops, setup};
use serde_json::{json, Value};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use sweep_core::guard::{classify, Os};
use sweep_core::model::{DenyReason, VolumeInfo};
use sweep_core::plan::Selection;
use sweep_core::platform::{Platform, Running};

/// Variables of the machine, such as `XDG_CONFIG_HOME` or `GIT_CONFIG_GLOBAL`, decide where
/// disk-sweep and git look. So each test runs again in a process with an empty environment,
/// where it may also set some. Returns whether this is that process.
fn isolated(test: &str) -> bool {
    const MARK: &str = "DS_TEST_ISOLATED";
    if std::env::var_os(MARK).is_some() {
        return true;
    }
    let keep = ["PATH", "TMPDIR"];
    let out = Command::new(std::env::current_exe().unwrap())
        .args([&format!("protected_tests::{test}"), "--exact"])
        .env_clear()
        .envs(keep.iter().filter_map(|k| Some((k, std::env::var_os(k)?))))
        .env("HOME", "/nonexistent")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(MARK, "1")
        .output()
        .unwrap();
    let text = [out.stdout, out.stderr].map(|o| String::from_utf8_lossy(&o).into_owned());
    assert!(out.status.success(), "{}", text.concat());
    assert!(text[0].contains("1 passed"), "{}", text[0]);
    false
}

struct FakeMac {
    home: PathBuf,
}

impl Platform for FakeMac {
    fn name(&self) -> &'static str {
        "fake-mac"
    }
    fn os(&self) -> Os {
        Os::MacOs
    }
    fn home(&self) -> PathBuf {
        self.home.clone()
    }
    fn data_roots(&self) -> Vec<PathBuf> {
        vec![self.home.clone()]
    }
    fn volume(&self, _: &Path) -> Option<VolumeInfo> {
        None
    }
    fn running(&self) -> Running {
        Running::default()
    }
}

/// Counts how often the watched folders, or files in them, are opened.
#[cfg(target_os = "linux")]
struct Alarm {
    fd: i32,
    watched: std::collections::HashMap<i32, PathBuf>,
}

#[cfg(target_os = "linux")]
impl Alarm {
    fn on(dirs: &[PathBuf]) -> Self {
        use std::os::unix::ffi::OsStrExt;
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK) };
        assert!(fd >= 0);
        let watched = dirs.iter().map(|d| {
            let c = std::ffi::CString::new(d.as_os_str().as_bytes()).unwrap();
            let mask = libc::IN_OPEN | libc::IN_ACCESS | libc::IN_DELETE;
            let wd = unsafe { libc::inotify_add_watch(fd, c.as_ptr(), mask) };
            assert!(wd >= 0, "{}", d.display());
            (wd, d.clone())
        });
        Self {
            watched: watched.collect(),
            fd,
        }
    }

    /// What was opened since the last call.
    fn opened(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut buf = [0u8; 65536];
        loop {
            let n = unsafe { libc::read(self.fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
            let mut at = 0;
            while at < n as usize {
                let int =
                    |i: usize| i32::from_ne_bytes(buf[at + i..at + i + 4].try_into().unwrap());
                out.extend(self.watched.get(&int(0)).cloned());
                at += 16 + int(12) as usize;
            }
        }
        out.sort();
        out.dedup();
        out
    }
}

#[cfg(target_os = "linux")]
impl Drop for Alarm {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}

const PROTECTED: &[&str] = &[
    "Desktop",
    "Documents",
    "Downloads",
    "Music",
    "Movies",
    ".Trash",
    "Pictures/Mine.photoslibrary",
    "code/app/Shots.photoslibrary",
    "Library/Mobile Documents",
    "Library/CloudStorage",
    "Library/Containers",
    "Library/Group Containers",
    "Library/Calendars",
    "Library/Reminders",
    "Library/Mail",
    "Library/Messages",
    "Library/Safari",
    "Library/HomeKit",
    "Library/Health",
    "Library/Cookies",
    "Library/Application Support/AddressBook",
    "Library/Application Support/CallHistoryDB",
    "Library/Application Support/com.apple.TCC",
    "Library/Application Support/Google",
];

struct Fake {
    dir: PathBuf,
    mac: FakeMac,
    #[cfg(target_os = "linux")]
    alarm: Alarm,
}

fn git(dir: &Path, args: &str) {
    let ok = Command::new("git")
        .arg("-C")
        .arg(dir)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
        .args(["-c", "commit.gpgsign=false"])
        .args(args.split(' '))
        .status()
        .unwrap();
    assert!(ok.success(), "{args}");
}

impl Fake {
    fn new(tag: &str) -> Self {
        let mut dir = std::env::temp_dir().canonicalize().unwrap();
        // The rules of macOS also hold for where the tests put their files.
        if classify(&dir, Path::new("/Users/me"), Os::MacOs).is_some() {
            dir = "/tmp".into();
        }
        dir.push(format!("ds-protected-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let home = dir.join("home");
        let mut dirs = Vec::new();
        for p in PROTECTED {
            // Something to find in each: a project, and a folder inside a folder.
            let inner = home.join(p).join("app/target");
            std::fs::create_dir_all(&inner).unwrap();
            std::fs::write(inner.join("f"), vec![1u8; 100_000]).unwrap();
            std::fs::write(home.join(p).join("app/Cargo.toml"), "").unwrap();
            dirs.extend([home.join(p), home.join(p).join("app"), inner]);
        }
        let docker = home.join("Library/Containers/com.docker.docker/Data/vms/0/data");
        std::fs::create_dir_all(&docker).unwrap();
        std::fs::write(docker.join("Docker.raw"), vec![1u8; 100_000]).unwrap();
        dirs.push(docker);
        for (file, size) in [
            ("Library/Caches/pip/x", 200_000),
            ("Documents-old/x", 5_000),
            ("code/app/target/debug/x", 300_000),
            ("code/app/Cargo.toml", 0),
            ("code/plain/target/debug/x", 300_000),
            ("code/plain/Cargo.toml", 0),
            ("code/plain/Downloads/x", 7_000),
        ] {
            let f = home.join(file);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, vec![1u8; size]).unwrap();
        }
        // A worktree whose repository is in a protected folder.
        let main = home.join("Documents/main");
        std::fs::create_dir_all(&main).unwrap();
        git(&main, "init -q -b main");
        git(&main, "commit -q --allow-empty -m init");
        let wt = home.join("code/wt");
        git(&main, &format!("worktree add -q {} -b wt", wt.display()));
        std::fs::create_dir_all(wt.join("target")).unwrap();
        std::fs::write(wt.join("target/x"), vec![1u8; 100_000]).unwrap();
        std::fs::write(wt.join("Cargo.toml"), "").unwrap();
        dirs.extend([
            main.clone(),
            main.join(".git"),
            main.join(".git/worktrees/wt"),
        ]);
        // Links that lead there.
        symlink(home.join("Documents"), home.join("code/docs")).unwrap();
        symlink(home.join("Library"), dir.join("lib")).unwrap();
        symlink(home.join("Documents"), home.join(".cursor")).unwrap();
        Self {
            mac: FakeMac { home },
            #[cfg(target_os = "linux")]
            alarm: Alarm::on(&dirs),
            dir,
        }
    }

    fn home(&self, p: &str) -> PathBuf {
        self.mac.home.join(p)
    }

    fn assert_untouched(&self, what: &str) {
        #[cfg(target_os = "linux")]
        assert_eq!(self.alarm.opened(), Vec::<PathBuf>::new(), "{what}");
        #[cfg(not(target_os = "linux"))]
        let _ = what;
    }

    fn assert_touched(&self, what: &str) {
        #[cfg(target_os = "linux")]
        assert_ne!(self.alarm.opened(), Vec::<PathBuf>::new(), "{what}");
        #[cfg(not(target_os = "linux"))]
        let _ = what;
    }

    fn scan(&self, path: &Path, include_protected: bool) -> anyhow::Result<Value> {
        ops::scan(
            &self.mac,
            &ops::ScanArgs {
                path: Some(path.into()),
                cache: Some("off".into()),
                include_protected,
                ..Default::default()
            },
        )
    }

    fn target(&self, include_protected: bool) -> ops::TargetArgs {
        ops::TargetArgs {
            include_protected,
            ..Default::default()
        }
    }

    fn projects(&self, root: Option<PathBuf>, include_protected: bool) -> anyhow::Result<Value> {
        ops::projects(
            &self.mac,
            &ops::ProjectArgs {
                root,
                min_mb: Some(0),
                include_protected,
                ..Default::default()
            },
        )
    }

    fn plan(&self, change: impl FnOnce(&mut ops::PlanArgs)) -> anyhow::Result<Value> {
        let mut a = ops::PlanArgs {
            out: Some(self.dir.join("plan.json")),
            ..Default::default()
        };
        change(&mut a);
        ops::make_plan(&self.mac, &a)
    }
}

impl Drop for Fake {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn left_out(v: &Value) -> Vec<String> {
    let places = v["not_measured"]["places"].as_array();
    let places = places.into_iter().flatten();
    places.map(|p| p["path"].as_str().unwrap().into()).collect()
}

/// The count and every name are in the JSON and in the text for humans.
fn assert_reported(v: &Value, expected: &[PathBuf]) {
    let names = left_out(v);
    assert_eq!(v["not_measured"]["count"], names.len(), "{v}");
    let text = ops::render_human(v);
    let at_least = text.contains(&format!("AT LEAST: {} location(s)", names.len()));
    assert_eq!(at_least, v.get("summary").is_some(), "{text}");
    assert!(
        text.contains(&format!("protects these locations): {}\n", names.len())),
        "{text}"
    );
    for n in &names {
        assert!(text.contains(&format!("  {n}  (")), "{n} in {text}");
    }
    for e in expected {
        assert!(
            names.contains(&e.display().to_string()),
            "{} in {names:?}",
            e.display()
        );
    }
}

#[test]
fn overview_and_scan() {
    if !isolated("overview_and_scan") {
        return;
    }
    let f = Fake::new("scan");
    let all: Vec<PathBuf> = PROTECTED.iter().map(|p| f.home(p)).collect();
    let args = |include_protected| ops::ScanArgs {
        cache: Some("off".into()),
        include_protected,
        ..Default::default()
    };
    let less = ops::overview(&f.mac, &args(false)).unwrap();
    f.assert_untouched("overview");
    assert_reported(&less, &all);
    assert_eq!(left_out(&less).len(), all.len());
    assert_eq!(less["summary"]["at_least"], true);
    assert_eq!(less["unmeasured"].as_array().unwrap().len(), 0, "{less}");

    let more = ops::overview(&f.mac, &args(true)).unwrap();
    f.assert_touched("overview --include-protected");
    assert!(more.get("not_measured").is_none());
    assert!(more["summary"].get("at_least").is_none());
    let bytes = |v: &Value| v["measured_bytes"].as_u64().unwrap();
    assert!(bytes(&more) >= bytes(&less) + 100_000 * all.len() as u64);

    let lib = f.scan(&f.home("Library"), false).unwrap();
    f.assert_untouched("scan ~/Library");
    assert_reported(&lib, &[f.home("Library/Mail")]);
    // By way of a link, the names are the ones the human used.
    let lib = f.scan(&f.dir.join("lib/"), false).unwrap();
    f.assert_untouched("scan by a link");
    let _ = lib;

    for named in [
        f.home("Documents"),
        f.home("documents/app"),
        f.home("code/../Documents"),
        f.home("code/docs"),
        f.home("code/docs/app"),
        f.dir.join("lib/Containers"),
        f.home("Pictures/Mine.photoslibrary"),
        PathBuf::from("/Volumes/USB"),
        PathBuf::from("/Users/someone"),
    ] {
        let e = f.scan(&named, false).unwrap_err().to_string();
        assert!(
            e.contains("not touched") && e.contains("--include-protected"),
            "{e}"
        );
        assert!(e.contains("app that runs disk-sweep"), "{e}");
        let e = f.projects(Some(named), false).unwrap_err().to_string();
        assert!(e.contains("not touched"), "{e}");
    }
    f.assert_untouched("named locations");
    let docs = f.scan(&f.home("Documents"), true).unwrap();
    assert!(docs["root"]["bytes"].as_u64().unwrap() >= 100_000);
    f.assert_touched("scan ~/Documents --include-protected");
    assert!(f.scan(&f.home("Documents-old"), false).is_ok());
}

#[test]
fn the_index_does_not_mix_scans() {
    if !isolated("the_index_does_not_mix_scans") {
        return;
    }
    let f = Fake::new("index");
    // The only test here that writes an index; the real place may not even be writable.
    std::env::set_var("DISK_SWEEP_CACHE_DIR", f.dir.join("index"));
    // Large enough to be recorded.
    std::fs::write(f.home("Library/Mail/big"), vec![1u8; 3 << 20]).unwrap();
    std::fs::write(f.home("Library/big"), vec![1u8; 3 << 20]).unwrap();
    #[cfg(target_os = "linux")]
    f.alarm.opened();
    let guard = |include| ops::guard(&f.mac, &[], include);
    let lib = f.home("Library");
    let paths = [true, false].map(|i| sweep_core::index::index_path(&lib, &guard(i)));
    assert_ne!(paths[0], paths[1]);
    let scan = |include_protected| {
        let args = ops::ScanArgs {
            path: Some(lib.clone()),
            include_protected,
            ..Default::default()
        };
        ops::scan(&f.mac, &args).unwrap()
    };
    // A link such as `~/Movies` on another disk is no folder, so the index knows only its parent.
    let calendars = f.home("Library/Calendars");
    std::fs::remove_dir_all(&calendars).unwrap();
    symlink("/Volumes/USB/Calendars", &calendars).unwrap();
    #[cfg(target_os = "linux")]
    f.alarm.opened();
    let more = scan(true);
    f.assert_touched("with everything");
    let mut totals = Vec::new();
    // The second time from the index.
    for strategy in ["fresh", "mtime"] {
        let v = scan(false);
        assert_eq!(v["cache"]["strategy"], strategy);
        f.assert_untouched(strategy);
        assert_reported(&v, &[f.home("Library/Mail"), calendars.clone()]);
        assert_eq!(v["summary"]["at_least"], true);
        totals.push(v["root"]["bytes"].as_u64().unwrap());
    }
    assert_eq!(totals[0], totals[1]);
    assert!(more["root"]["bytes"].as_u64().unwrap() > totals[0] + (3 << 20));
}

#[test]
fn candidates_and_custom_rules() {
    if !isolated("candidates_and_custom_rules") {
        return;
    }
    let f = Fake::new("rules");
    let docker = f.home("Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw");
    let rules = f.dir.join("rules");
    std::fs::create_dir_all(&rules).unwrap();
    let rule = |id: &str, path: &str| {
        format!(
            "[[rule]]\nid = \"{id}\"\ntitle = \"t\"\npaths = [\"{path}\"]\nkind = \"cache\"\n\
             login_risk = \"none\"\nregenerable = true\naction = \"delete\"\nreuse = \"unlikely\"\n"
        )
    };
    // Patterns that would open folders on their way, and a folder that contains protected ones.
    let own = [
        rule("star", "~/*/app"),
        rule("deep", "~/**/target"),
        rule("whole", "~/Library"),
        rule("link", "~/code/docs/app"),
    ];
    std::fs::write(rules.join("own.toml"), own.concat()).unwrap();
    for custom in [false, true] {
        let mut t = f.target(false);
        t.rules_dirs.extend(custom.then(|| rules.clone()));
        let v = ops::candidates(&f.mac, &t, 0).unwrap();
        f.assert_untouched("candidates");
        assert_reported(&v, std::slice::from_ref(&docker));
        let found = v["candidates"].as_array().unwrap();
        let ids: Vec<&str> = found
            .iter()
            .map(|c| c["rule_id"].as_str().unwrap())
            .collect();
        assert!(
            ids.contains(&"pip-cache") && !ids.contains(&"docker-desktop-disk"),
            "{ids:?}"
        );
        let places = v["not_measured"]["places"].as_array().unwrap();
        assert!(places.iter().any(|p| p["rule"] == "docker-desktop-disk"));
        if custom {
            assert_reported(&v, &[f.home("Documents/app"), f.home("code/docs/app")]);
            let whole = found.iter().find(|c| c["rule_id"] == "whole").unwrap();
            assert_ne!(whole["status"]["state"], "unblocked", "{whole}");
        }
    }
    let mut t = f.target(true);
    t.rules_dirs.push(rules);
    let v = ops::candidates(&f.mac, &t, 0).unwrap();
    f.assert_touched("candidates --include-protected");
    let found = v["candidates"].as_array().unwrap();
    assert!(found.iter().any(|c| c["path"] == docker.to_str().unwrap()));
}

#[test]
fn projects_and_git() {
    if !isolated("projects_and_git") {
        return;
    }
    let f = Fake::new("projects");
    // A checkout whose repository is elsewhere.
    let linked = f.home("code/linked");
    std::fs::create_dir_all(linked.join("target")).unwrap();
    std::fs::write(linked.join("Cargo.toml"), "").unwrap();
    symlink(f.home("Documents/main/.git"), linked.join(".git")).unwrap();
    // Markers in a protected location, below a link and below a folder.
    let settings = f.home("Documents/Settings");
    std::fs::create_dir_all(&settings).unwrap();
    std::fs::write(settings.join("ProjectVersion.txt"), "").unwrap();
    std::fs::create_dir_all(f.home("code/unity/Temp")).unwrap();
    symlink(&settings, f.home("code/unity/ProjectSettings")).unwrap();
    std::fs::create_dir_all(f.home("Documents/target")).unwrap();
    std::fs::write(f.home("Documents/Cargo.toml"), "").unwrap();
    #[cfg(target_os = "linux")]
    f.alarm.opened();
    let v = f.projects(None, false).unwrap();
    f.assert_untouched("projects");
    assert_reported(&v, &[f.home("Desktop"), f.home("Documents")]);
    let found = v["artifacts"].as_array().unwrap();
    let paths: Vec<&str> = found.iter().map(|a| a["path"].as_str().unwrap()).collect();
    assert!(paths.contains(&f.home("code/plain/target").to_str().unwrap()));
    for p in ["code/unity/Temp", "Documents/target"] {
        let p = f.home(p);
        assert!(!paths.contains(&p.to_str().unwrap()), "{p:?} in {paths:?}");
    }
    // git could not be asked about these two, so nobody advises to delete them.
    for p in ["code/linked/target", "code/wt/target"] {
        let a = found
            .iter()
            .find(|a| a["path"] == f.home(p).to_str().unwrap());
        let a = a.unwrap_or_else(|| panic!("{p} in {paths:?}"));
        assert_ne!(a["outlook"]["verdict"], "delete", "{a}");
        assert_eq!(a["git"]["state"], "unknown", "{a}");
    }
    let v = f.projects(None, true).unwrap();
    f.assert_touched("projects --include-protected");
    assert!(v["artifacts"].as_array().unwrap().len() > found.len());
}

#[test]
fn git_settings_that_lead_to_protected_locations() {
    if !isolated("git_settings_that_lead_to_protected_locations") {
        return;
    }
    let f = Fake::new("gitconfig");
    let project = f.home("code/plain");
    let state = || {
        let v = f.projects(Some(project.clone()), false).unwrap();
        f.assert_untouched("git settings");
        v["artifacts"][0]["git"]["has_remote"].clone()
    };
    git(&project, "init -q -b topic");
    std::fs::write(project.join(".git/x"), "").unwrap();
    git(&project, "add Cargo.toml");
    assert_eq!(state(), false, "git runs where nothing is in the way");
    let config = project.join(".git/config");
    let original = std::fs::read_to_string(&config).unwrap();
    for more in [
        "[include]\n\tpath = ~/Documents/gitconfig\n",
        "[include]\n\tpath = ~/Docu\\\nments/gitconfig\n",
        "[includeIf \"gitdir:~/code/\"]\n\tpath = ~/Documents/gitconfig\n",
        "[includeIf \"onbranch:main\"]\n\tpath = ~/Documents/gitconfig\n",
        "[mailmap]\n\tfile = ~/Documents/mailmap\n",
        "[include] path = \"../../../Documents/gitconfig\"\n",
        "[core]\n\texcludesFile = ~/Desktop/ignore\n",
        "[core]\n\tworktree = ../../../Documents/app\n",
    ] {
        std::fs::write(&config, format!("{original}{more}")).unwrap();
        assert_eq!(state(), Value::Null, "{more}");
    }
    // Settings for other work do not matter here.
    let for_work = "[includeIf \"gitdir:~/Documents/work/\"]\n\tpath = ~/Documents/gitconfig\n";
    std::fs::write(&config, format!("{original}{for_work}")).unwrap();
    assert_eq!(state(), false);
    std::fs::write(&config, &original).unwrap();
    let pack = project.join(".git/objects/pack");
    std::fs::remove_dir(&pack).unwrap();
    symlink(f.home("Documents/main/.git/objects/pack"), &pack).unwrap();
    assert_eq!(state(), Value::Null);
    std::fs::remove_file(&pack).unwrap();
    let alternates = project.join(".git/objects/info/alternates");
    std::fs::write(
        &alternates,
        f.home("Documents/main/.git/objects\n").to_str().unwrap(),
    )
    .unwrap();
    assert_eq!(state(), Value::Null);
    std::fs::remove_file(alternates).unwrap();
    // The settings of the user also count where there is no checkout.
    let user = f.home(".gitconfig");
    // A repository without a checkout around a project, with settings of its own.
    let bare = f.home("code/bare");
    std::fs::create_dir_all(bare.join("app/target")).unwrap();
    git(&bare, "init -q --bare");
    std::fs::write(bare.join("app/Cargo.toml"), "").unwrap();
    let config = "[include]\n\tpath = ~/Documents/main/.git/config\n";
    std::fs::write(bare.join("config"), config).unwrap();
    f.projects(Some(bare), false).unwrap();
    f.assert_untouched("a repository without a checkout");
    let everywhere = || {
        f.projects(None, false).unwrap();
        f.assert_untouched("git without a checkout");
    };
    for file in [user.clone(), f.home(".config/git/config")] {
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, for_work).unwrap();
        assert_eq!(state(), false);
        std::fs::write(&file, "[include]\n\tpath = ~/Documents/main/.git/config\n").unwrap();
        assert_eq!(state(), Value::Null);
        everywhere();
        std::fs::remove_file(&file).unwrap();
    }
    symlink(f.home("Documents/gitconfig"), &user).unwrap();
    assert_eq!(state(), Value::Null);
    std::fs::remove_file(&user).unwrap();
}

#[test]
fn variables_that_lead_git_to_protected_locations() {
    if !isolated("variables_that_lead_git_to_protected_locations") {
        return;
    }
    let f = Fake::new("gitenv");
    let project = f.home("code/plain");
    git(&project, "init -q -b topic");
    git(&project, "add Cargo.toml");
    let ours = f.home("gitconfig");
    std::fs::write(&ours, "[remote \"x\"]\n\turl = https://h.example/o/r\n").unwrap();
    let theirs = f.home("Documents/main/.git/config");
    let objects = f.home("Documents/main/.git/objects");
    let log = f.home("Documents/app/f");
    let ours = ours.to_str().unwrap();
    let theirs = theirs.to_str().unwrap();
    let include = format!("'include.path={theirs}'");
    // Whether git sees a remote; `Null` if it was not asked.
    let (seen, unseen, not_asked) = (Value::Bool(true), Value::Bool(false), Value::Null);
    for (name, value, expected) in [
        ("GIT_CONFIG_GLOBAL", ours, &seen),
        ("GIT_CONFIG_GLOBAL", theirs, &not_asked),
        ("GIT_CONFIG_PARAMETERS", &include, &not_asked),
        (
            "XDG_CONFIG_HOME",
            f.home("Documents").to_str().unwrap(),
            &not_asked,
        ),
        // Not passed on; where git would then fail, it is not asked.
        ("GIT_CONFIG", theirs, &unseen),
        (
            "GIT_DIR",
            f.home("Documents/main/.git").to_str().unwrap(),
            &unseen,
        ),
        (
            "GIT_WORK_TREE",
            f.home("Documents/app").to_str().unwrap(),
            &unseen,
        ),
        (
            "GIT_COMMON_DIR",
            f.home("Documents/main/.git").to_str().unwrap(),
            &unseen,
        ),
        (
            "GIT_OBJECT_DIRECTORY",
            objects.to_str().unwrap(),
            &not_asked,
        ),
        (
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            objects.to_str().unwrap(),
            &not_asked,
        ),
        ("GIT_TRACE", log.to_str().unwrap(), &unseen),
    ] {
        std::env::set_var(name, value);
        let v = f.projects(Some(project.clone()), false).unwrap();
        std::env::remove_var(name);
        f.assert_untouched(name);
        assert_eq!(
            &v["artifacts"][0]["git"]["has_remote"], expected,
            "{name}={value}"
        );
    }
    for (no_system, file, expected) in [
        ("1", theirs, &unseen),
        ("0", theirs, &not_asked),
        ("0", ours, &seen),
    ] {
        std::env::set_var("GIT_CONFIG_NOSYSTEM", no_system);
        std::env::set_var("GIT_CONFIG_SYSTEM", file);
        let v = f.projects(Some(project.clone()), false).unwrap();
        f.assert_untouched("GIT_CONFIG_SYSTEM");
        assert_eq!(&v["artifacts"][0]["git"]["has_remote"], expected, "{file}");
    }
}

#[test]
fn work_that_git_cannot_show_is_not_deleted() {
    if !isolated("work_that_git_cannot_show_is_not_deleted") {
        return;
    }
    let f = Fake::new("unknown");
    let target = f.home("code/wt/target");
    let v = f
        .plan(|a| {
            a.selection.paths = vec![target.clone()];
            a.project_roots = vec![f.home("code")];
        })
        .unwrap();
    f.assert_untouched("plan");
    assert_eq!(v["items"], 1, "{v}");
    let text = |v: &Value| v.as_str().unwrap().to_string();
    // Only then can git be asked.
    assert!(text(&v["apply_command"]).ends_with(" --include-protected"));
    assert!(text(&v["next_step"]).contains("permission dialogs"));
    let file = f.dir.join("plan.json");
    assert!(ops::apply_command(&f.mac, &file, false).ends_with(" --include-protected"));
    f.assert_untouched("apply_command");
    // As after a change by someone who did not look.
    std::fs::write(f.home("code/wt/new.rs"), "").unwrap();
    for include_protected in [false, true] {
        let v = ops::apply(&f.mac, &file, false, &f.target(include_protected)).unwrap();
        assert_eq!(v["removed"].as_array().unwrap().len(), 0, "{v}");
        let why = text(&v["skipped"][0]["reason"]);
        let expected = ["git was not asked", "untracked files"][usize::from(include_protected)];
        assert!(why.contains(expected), "{why}");
        if !include_protected {
            f.assert_untouched("apply");
        }
    }
    assert!(target.exists());
}

/// The build output of a linked worktree, named for the plan. Whatever happens to its
/// repository, no more is deleted than on a system without protected locations.
#[test]
fn worktrees_that_change_after_the_plan() {
    if !isolated("worktrees_that_change_after_the_plan") {
        return;
    }
    struct Elsewhere(FakeMac);
    impl Platform for Elsewhere {
        fn name(&self) -> &'static str {
            "elsewhere"
        }
        fn os(&self) -> Os {
            Os::Other
        }
        fn home(&self) -> PathBuf {
            self.0.home()
        }
        fn volume(&self, _: &Path) -> Option<VolumeInfo> {
            None
        }
        fn running(&self) -> Running {
            Running::default()
        }
    }
    let f = Fake::new("moved");
    let other = Elsewhere(FakeMac {
        home: f.mac.home.clone(),
    });
    let file = f.dir.join("plan.json");
    let wt = f.home("work/wt");
    let target = wt.join("target");
    // Whether it is deleted: (how it was planned and applied, deleted).
    let run = |repo: &str, change: &str, old_plan: bool, p: &dyn Platform, include: bool| {
        let _ = std::fs::remove_dir_all(f.home("work"));
        let main = f.home(repo);
        let _ = std::fs::remove_dir_all(&main);
        std::fs::create_dir_all(&main).unwrap();
        git(&main, "init -q -b main");
        std::fs::write(main.join(".gitignore"), "target\n").unwrap();
        std::fs::write(main.join("Cargo.toml"), "").unwrap();
        git(&main, "add .");
        git(&main, "commit -q -m init");
        git(&main, "update-ref refs/remotes/origin/main main");
        git(&main, &format!("worktree add -q {} -b wt", wt.display()));
        std::fs::create_dir_all(target.join("debug")).unwrap();
        let plan = |include_protected| {
            let args = ops::PlanArgs {
                target: f.target(include_protected),
                selection: Selection {
                    paths: vec![target.clone()],
                    ..Default::default()
                },
                project_roots: vec![f.home("work")],
                out: Some(file.clone()),
                ..Default::default()
            };
            assert_eq!(ops::make_plan(p, &args).unwrap()["items"], 1);
        };
        plan(false);
        let mut saved: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        let basis = saved["items"][0]["basis"].as_object_mut().unwrap();
        let recorded = basis.remove("git_not_asked");
        let is_out = p.os() == Os::MacOs && repo.starts_with("Documents");
        assert_eq!(recorded, is_out.then_some(Value::Bool(true)));
        if old_plan {
            std::fs::write(&file, saved.to_string()).unwrap();
        }
        match change {
            "" => {}
            "repository moved" => {
                let to = f.home("moved");
                let _ = std::fs::remove_dir_all(&to);
                std::fs::rename(&main, to).unwrap();
            }
            "no .git" => std::fs::remove_file(wt.join(".git")).unwrap(),
            "new file" => std::fs::write(wt.join("new.rs"), "").unwrap(),
            "commit" => git(&wt, "commit -q --allow-empty -m more"),
            _ => unreachable!(),
        }
        let v = ops::apply(p, &file, false, &f.target(include)).unwrap();
        let removed = v["removed"].as_array().unwrap().len() == 1;
        assert_eq!(removed, !target.exists());
        (removed, v["skipped"][0]["reason"].to_string())
    };
    for (change, expected) in [
        ("", true),
        ("repository moved", false),
        ("no .git", false),
        ("new file", false),
        ("commit", false),
    ] {
        // Out in the open the guard makes no difference.
        for p in [&other as &dyn Platform, &f.mac] {
            for include in [false, true] {
                let (removed, why) = run("open/main", change, false, p, include);
                assert_eq!(removed, expected, "{change}, {}: {why}", p.name());
            }
        }
        let (removed, _) = run("Documents/moving", change, false, &other, false);
        assert_eq!(removed, expected, "{change}");
        let (removed, why) = run("Documents/moving", change, false, &f.mac, true);
        assert_eq!(removed, expected, "{change}: {why}");
        if change == "repository moved" {
            assert!(why.contains("not asked when the plan was made"), "{why}");
        }
        // Without the flag git is never asked.
        let (removed, _) = run("Documents/moving", change, false, &f.mac, false);
        assert!(!removed, "{change}");
    }
    // A plan without the record is judged as before.
    assert!(run("Documents/moving", "repository moved", true, &f.mac, true).0);
}

/// `git rev-parse --show-superproject-working-tree` looks at the repository around a checkout.
#[test]
fn repositories_around_a_checkout() {
    if !isolated("repositories_around_a_checkout") {
        return;
    }
    let f = Fake::new("around");
    let outer = f.home("code/outer");
    let inner = outer.join("sub/inner");
    std::fs::create_dir_all(inner.join("target")).unwrap();
    std::fs::write(inner.join("Cargo.toml"), "").unwrap();
    git(&inner, "init -q -b topic");
    git(&inner, "add Cargo.toml");
    let theirs = f.home("Documents/main/.git");
    let include = format!("[include]\n\tpath = {}/config\n", theirs.display());
    let has_remote = |what: &str| {
        let v = f.projects(Some(inner.clone()), false).unwrap();
        f.assert_untouched(what);
        v["artifacts"][0]["git"]["has_remote"].clone()
    };
    let (asked, not_asked) = (Value::Bool(false), Value::Null);
    assert_eq!(has_remote("nothing around it"), asked);

    let dot_git = outer.join(".git");
    symlink(&theirs, &dot_git).unwrap();
    assert_eq!(has_remote("a link"), not_asked);
    // Nothing tells of the uncommitted files, so a plan must not be carried out either.
    let target = inner.join("target");
    let v = f.plan(|a| {
        a.selection.paths = vec![target.clone()];
        a.project_roots = vec![inner.clone()];
    });
    assert_eq!(v.unwrap()["items"], 1);
    let file = f.dir.join("plan.json");
    let v = ops::apply(&f.mac, &file, false, &f.target(false)).unwrap();
    assert_eq!(v["removed"].as_array().unwrap().len(), 0, "{v}");
    f.assert_untouched("apply");
    std::fs::remove_file(&dot_git).unwrap();

    std::fs::write(&dot_git, format!("gitdir: {}\n", theirs.display())).unwrap();
    assert_eq!(has_remote("a file"), not_asked);
    std::fs::remove_file(&dot_git).unwrap();

    git(&outer, "init -q -b topic");
    assert_eq!(has_remote("a repository in the open"), asked);
    let config = std::fs::read_to_string(dot_git.join("config")).unwrap();
    std::fs::write(dot_git.join("config"), format!("{config}{include}")).unwrap();
    assert_eq!(has_remote("its settings"), not_asked);
    // git passes over a folder that is only called `.git`.
    std::fs::create_dir_all(outer.join("sub/.git")).unwrap();
    assert_eq!(has_remote("further up"), not_asked);
    std::fs::remove_dir_all(outer.join("sub/.git")).unwrap();
    // The closest one counts, also without a checkout.
    git(&outer.join("sub"), "init -q --bare");
    assert_eq!(has_remote("a bare repository"), asked);
    std::fs::write(outer.join("sub/config"), include).unwrap();
    assert_eq!(has_remote("settings of a bare repository"), not_asked);
}

#[test]
fn rule_packs_that_are_links() {
    if !isolated("rule_packs_that_are_links") {
        return;
    }
    let f = Fake::new("packs");
    let plan = f.plan(|a| {
        a.target.include_protected = true;
        a.selection.rule_ids = vec!["pip-cache".into()];
    });
    let command = plan.unwrap()["apply_command"].to_string();
    assert!(!command.contains("--include-protected"), "{command}");
    let file = f.dir.join("plan.json");
    let needed = || ops::apply_command(&f.mac, &file, false).ends_with(" --include-protected");
    assert!(!needed());

    let rules = f.home(".config/disk-sweep/rules");
    std::fs::create_dir_all(&rules).unwrap();
    std::fs::write(rules.join("a.toml"), "").unwrap();
    std::fs::write(f.home("Documents/own.toml"), "").unwrap();
    // Not a rule pack, so nothing reads it.
    symlink(f.home("Documents/own.toml"), rules.join("b.txt")).unwrap();
    assert!(!needed());
    symlink(f.home("Documents/own.toml"), rules.join("b.toml")).unwrap();
    #[cfg(target_os = "linux")]
    f.alarm.opened();
    assert!(needed());
    let e = ops::apply(&f.mac, &file, true, &f.target(false)).unwrap_err();
    assert!(e.to_string().contains("not touched"), "{e}");
    f.assert_untouched("apply");

    // Every tool that can refuse for this reason takes what the refusal advises.
    let call = |args| mcp::call(&f.mac, "rules", args, false);
    let e = call(json!({})).unwrap_err().to_string();
    assert!(e.contains("MCP: include_protected"), "{e}");
    f.assert_untouched("rules");
    assert!(call(json!({"include_protected": true})).is_ok());
    for tool in mcp::tools(true).as_array().unwrap() {
        let takes = &tool["inputSchema"]["properties"]["include_protected"];
        assert_eq!(takes["type"], "boolean", "{}", tool["name"]);
    }
}

#[test]
fn commands_have_the_flag_where_they_need_it() {
    if !isolated("commands_have_the_flag_where_they_need_it") {
        return;
    }
    let f = Fake::new("flag");
    std::fs::create_dir_all(f.home("code/plain/target/X.photoslibrary")).unwrap();
    std::fs::create_dir_all(f.home("code/other/target")).unwrap();
    std::fs::write(f.home("code/other/Cargo.toml"), "").unwrap();
    let plan_file = f.dir.join("plan.json");
    for (root, path, out, needed) in [
        ("code/other", "code/other/target", plan_file.clone(), false),
        ("code/plain", "code/plain/target", plan_file.clone(), true),
        ("code/docs", "code/docs/app/target", plan_file.clone(), true),
        ("code/wt", "code/wt/target", plan_file.clone(), true),
        (
            "code/other",
            "code/other/target",
            f.home("Desktop/p.json"),
            true,
        ),
    ] {
        let v = f
            .plan(|a| {
                a.target.include_protected = true;
                a.selection.paths = vec![f.home(path)];
                a.project_roots = vec![f.home(root)];
                a.out = Some(out.clone());
            })
            .unwrap();
        assert_eq!(v["items"], 1, "{v}");
        for command in [
            v["apply_command"].as_str().unwrap(),
            &ops::apply_command(&f.mac, &out, false),
        ] {
            let has = command.ends_with(" --include-protected");
            assert_eq!(has, needed, "{path}: {command}");
        }
    }
    for (path, needed) in [
        (PathBuf::from("/Users/someone"), true),
        (f.home("Library/Caches/x"), false),
    ] {
        let (_, command) = f.mac.deny_hint(&path, DenyReason::Permission);
        let command = command.unwrap();
        assert!(command.starts_with("sudo disk-sweep scan "), "{command}");
        assert_eq!(
            command.contains(" --include-protected"),
            needed,
            "{command}"
        );
    }
}

#[test]
fn plan_and_apply() {
    if !isolated("plan_and_apply") {
        return;
    }
    let f = Fake::new("plan");
    let docker = "docker-desktop-disk".to_string();
    let v = f
        .plan(|a| {
            a.selection.rule_ids = vec![docker.clone(), "pip-cache".into()];
            a.selection.include_non_regenerable = true;
            a.project_roots = vec![f.home("code")];
        })
        .unwrap();
    f.assert_untouched("plan");
    assert_eq!(v["items"], 1, "{v}");
    assert!(!v["apply_command"]
        .as_str()
        .unwrap()
        .contains("--include-protected"));
    assert_reported(&v, &[]);
    type Change<'a> = Box<dyn FnOnce(&mut ops::PlanArgs) + 'a>;
    let refused: [Change; 3] = [
        Box::new(|a| a.project_roots = vec![f.home("Documents")]),
        Box::new(|a| a.selection.paths = vec![f.home("Documents/app/target")]),
        Box::new(|a| a.out = Some(f.home("Desktop/plan.json"))),
    ];
    for change in refused {
        let e = f.plan(change).unwrap_err().to_string();
        assert!(e.contains("not touched"), "{e}");
    }
    f.assert_untouched("refused plans");

    // A plan made with everything included.
    let v = f
        .plan(|a| {
            a.target.include_protected = true;
            a.selection = Selection {
                rule_ids: vec![docker],
                paths: vec![f.home("Documents/app/target")],
                include_non_regenerable: true,
                ..Default::default()
            };
            a.project_roots = vec![f.home("Documents")];
        })
        .unwrap();
    f.assert_touched("plan --include-protected");
    assert_eq!(v["items"], 2, "{v}");
    assert!(v["apply_command"]
        .as_str()
        .unwrap()
        .contains("--include-protected"));
    let file = f.dir.join("plan.json");
    for dry_run in [true, false] {
        let v = ops::apply(&f.mac, &file, dry_run, &f.target(false)).unwrap();
        f.assert_untouched("apply");
        assert_eq!(v["removed"].as_array().unwrap().len(), 0, "{v}");
        assert_eq!(v["skipped"].as_array().unwrap().len(), 2, "{v}");
        assert!(v["skipped"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("not touched"));
        assert_reported(&v, &[]);
    }
    let hidden = f.home("Documents/plan.json");
    std::fs::copy(&file, &hidden).unwrap();
    #[cfg(target_os = "linux")]
    f.alarm.opened();
    assert!(ops::apply(&f.mac, &hidden, true, &f.target(false)).is_err());
    f.assert_untouched("a plan in ~/Documents");
    let v = ops::apply(&f.mac, &file, false, &f.target(true)).unwrap();
    assert_eq!(v["removed"].as_array().unwrap().len(), 2, "{v}");
    assert!(!f.home("Documents/app/target").exists());
}

#[test]
fn nothing_is_deleted_around_protected_locations() {
    if !isolated("nothing_is_deleted_around_protected_locations") {
        return;
    }
    let f = Fake::new("inside");
    let inside = f.home("code/plain/target/X.photoslibrary");
    std::fs::create_dir_all(&inside).unwrap();
    let target = f.home("code/plain/target");
    let plan = |include| {
        f.plan(|a| {
            a.target.include_protected = include;
            a.selection.paths = vec![target.clone()];
            a.project_roots = vec![f.home("code")];
        })
        .unwrap()
    };
    assert_eq!(plan(false)["items"], 0);
    let v = f.projects(Some(f.home("code/plain")), false).unwrap();
    assert_eq!(v["artifacts"][0]["status"]["state"], "unreadable", "{v}");
    assert_eq!(v["summary"]["blocked_by_running_apps"], "0 B", "{v}");
    assert_eq!(v["summary"]["unblocked_count"], 0, "{v}");
    assert_eq!(plan(true)["items"], 1);
    let file = f.dir.join("plan.json");
    let v = ops::apply(&f.mac, &file, false, &f.target(false)).unwrap();
    assert_eq!(v["removed"].as_array().unwrap().len(), 0, "{v}");
    assert!(inside.exists());
}

#[test]
fn doctor_and_setup() {
    if !isolated("doctor_and_setup") {
        return;
    }
    use setup::Agent::{ClaudeDesktop, Cursor};
    let f = Fake::new("doctor");
    let v = setup::doctor_for(&f.mac, false, vec![ClaudeDesktop, Cursor]).unwrap();
    f.assert_untouched("doctor");
    assert_eq!(v["full_disk_access"], Value::Null);
    let access = f.home("Library/Application Support/com.apple.TCC");
    assert_reported(&v, &[access.clone(), f.home("Documents")]);
    for apply in [false, true] {
        let v = setup::setup(
            &f.mac,
            &setup::SetupOpts {
                agents: vec![ClaudeDesktop, Cursor],
                skill: true,
                mcp: true,
                remove: false,
                apply,
                include_protected: false,
            },
        )
        .unwrap();
        f.assert_untouched("setup");
        assert_reported(&v, &[f.home("Documents")]);
        // `~/.cursor` is a link to `~/Documents` here.
        assert_eq!(v["steps"][1]["state"], "not-checked", "{v}");
        assert!(v["steps"][1]["note"]
            .as_str()
            .unwrap()
            .contains("not touched"));
    }
    std::fs::write(access.join("TCC.db"), "").unwrap();
    #[cfg(target_os = "linux")]
    f.alarm.opened();
    let v = setup::doctor_for(&f.mac, true, vec![ClaudeDesktop]).unwrap();
    f.assert_touched("doctor --include-protected");
    assert_eq!(v["full_disk_access"], true);
}

#[test]
fn programs_of_agents_and_the_binary_on_path() {
    if !isolated("programs_of_agents_and_the_binary_on_path") {
        return;
    }
    use setup::Agent::{ClaudeCode, Codex};
    use std::os::unix::fs::PermissionsExt;
    let f = Fake::new("agents");
    let bin = f.dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let ran = f.dir.join("ran");
    for name in ["claude", "codex"] {
        let script = format!("#!/bin/sh\necho {name} >> '{}'\n", ran.display());
        std::fs::write(bin.join(name), script).unwrap();
        std::fs::set_permissions(bin.join(name), PermissionsExt::from_mode(0o755)).unwrap();
    }
    let path = std::env::var("PATH").unwrap();
    std::env::set_var("PATH", format!("{}:{path}", bin.display()));
    let doctor = || {
        let v = setup::doctor_for(&f.mac, false, vec![ClaudeCode, Codex]).unwrap();
        f.assert_untouched("doctor");
        let steps = v["integrations"].as_array().unwrap().clone();
        let mcp: Vec<Value> = steps.into_iter().filter(|s| s["kind"] == "mcp").collect();
        (v, mcp)
    };
    // One is a link itself, the other has a settings file that is.
    symlink(f.home("Documents"), f.home(".codex")).unwrap();
    std::fs::create_dir_all(f.home(".claude")).unwrap();
    let settings = f.home(".claude/settings.json");
    symlink(f.home("Documents/settings.json"), &settings).unwrap();
    let (_, mcp) = doctor();
    assert_eq!(mcp.len(), 2);
    for step in mcp {
        assert_eq!(step["state"], "not-checked", "{step}");
        assert_eq!(step["action"], "none", "{step}");
        assert!(step["note"].as_str().unwrap().contains("not touched"));
    }
    assert!(!ran.exists());
    for link in [settings, f.home(".codex")] {
        std::fs::remove_file(link).unwrap();
    }
    let (v, mcp) = doctor();
    assert!(mcp.iter().all(|s| s["state"] == "current"), "{mcp:?}");
    assert!(ran.exists());
    assert_eq!(v["on_path_checked"], true, "{v}");

    let hidden = f.home("Documents/disk-sweep");
    std::fs::write(&hidden, "").unwrap();
    symlink(&hidden, bin.join("disk-sweep")).unwrap();
    #[cfg(target_os = "linux")]
    f.alarm.opened();
    let (v, _) = doctor();
    assert_eq!(v["on_path"], bin.join("disk-sweep").to_str().unwrap());
    assert_eq!(v["on_path_checked"], false);
    let next = v["next_steps"].to_string();
    assert!(next.contains("was not checked"), "{next}");
    assert!(!next.contains("not this binary"), "{next}");
}
