//! No entry point opens a location that macOS protects, unless the human asked for it.
//!
//! Runs the rules of macOS on a made-up home. On Linux the kernel reports every folder that is
//! opened, whoever opens it, so this also covers `git` and code that forgot the guard.

use crate::{ops, setup};
use serde_json::Value;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;
use sweep_core::guard::Os;
use sweep_core::model::VolumeInfo;
use sweep_core::plan::Selection;
use sweep_core::platform::{Platform, Running};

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
        // It names a folder outside the made-up home.
        static ENV: std::sync::Once = std::sync::Once::new();
        ENV.call_once(|| std::env::remove_var("XDG_CONFIG_HOME"));
        let dir = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("ds-protected-{tag}-{}", std::process::id()));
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
        // Untracked folders in a checkout, which `git status` would open.
        git(&home.join("code/app"), "init -q -b topic");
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
    let more = scan(true);
    f.assert_touched("with everything");
    let mut totals = Vec::new();
    // The second time from the index.
    for strategy in ["fresh", "mtime"] {
        let v = scan(false);
        assert_eq!(v["cache"]["strategy"], strategy);
        f.assert_untouched(strategy);
        assert_reported(&v, &[f.home("Library/Mail")]);
        totals.push(v["root"]["bytes"].as_u64().unwrap());
    }
    assert_eq!(totals[0], totals[1]);
    assert!(more["root"]["bytes"].as_u64().unwrap() > totals[0] + (3 << 20));
}

#[test]
fn candidates_and_custom_rules() {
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
            assert_ne!(whole["status"]["state"], "ready", "{whole}");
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
    let f = Fake::new("projects");
    let v = f.projects(None, false).unwrap();
    f.assert_untouched("projects");
    assert_reported(&v, &[f.home("Desktop"), f.home("Documents")]);
    let found = v["artifacts"].as_array().unwrap();
    let paths: Vec<&str> = found.iter().map(|a| a["path"].as_str().unwrap()).collect();
    assert!(paths.contains(&f.home("code/plain/target").to_str().unwrap()));
    // git could not be asked about these two, so nobody advises to delete them.
    for p in ["code/app/target", "code/wt/target"] {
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
        "[include] path = \"../../../Documents/gitconfig\"\n",
        "[core]\n\texcludesFile = ~/Desktop/ignore\n",
        "[core]\n\tworktree = ../../../Documents/app\n",
    ] {
        std::fs::write(&config, format!("{original}{more}")).unwrap();
        assert_eq!(state(), Value::Null, "{more}");
    }
    std::fs::write(&config, &original).unwrap();
    let alternates = project.join(".git/objects/info/alternates");
    std::fs::write(
        &alternates,
        f.home("Documents/main/.git/objects\n").to_str().unwrap(),
    )
    .unwrap();
    assert_eq!(state(), Value::Null);
    std::fs::remove_file(alternates).unwrap();
    symlink(f.home("Documents/gitconfig"), f.home(".gitconfig")).unwrap();
    assert_eq!(state(), Value::Null);
}

#[test]
fn plan_and_apply() {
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
    assert_eq!(plan(true)["items"], 1);
    let file = f.dir.join("plan.json");
    let v = ops::apply(&f.mac, &file, false, &f.target(false)).unwrap();
    assert_eq!(v["removed"].as_array().unwrap().len(), 0, "{v}");
    assert!(inside.exists());
}

#[test]
fn doctor_and_setup() {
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
