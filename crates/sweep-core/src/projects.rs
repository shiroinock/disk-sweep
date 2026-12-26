//! Build-artifact discovery in project trees, in the style of kondo / npkill:
//! a marker file identifies the project type, which names the directories that are
//! safe to delete because the build regenerates them.

use crate::git::{self, GitInfo, MergeState};
use crate::model::{Action, Candidate, CandidateStatus, Kind, LoginRisk};
use crate::platform::running_executables;
use crate::scan::size_of;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

pub struct ProjectType {
    pub id: &'static str,
    /// Any of these files in a directory marks it as a project root.
    pub markers: &'static [&'static str],
    pub artifacts: &'static [&'static str],
}

pub const PROJECT_TYPES: &[ProjectType] = &[
    ProjectType {
        id: "rust",
        markers: &["Cargo.toml"],
        artifacts: &["target"],
    },
    ProjectType {
        id: "node",
        markers: &["package.json"],
        artifacts: &[
            "node_modules",
            ".next",
            ".nuxt",
            ".turbo",
            ".parcel-cache",
            ".svelte-kit",
            ".angular",
        ],
    },
    ProjectType {
        id: "python",
        markers: &["pyproject.toml", "setup.py", "requirements.txt", "Pipfile"],
        artifacts: &[
            ".venv",
            "venv",
            "__pycache__",
            ".pytest_cache",
            ".mypy_cache",
            ".ruff_cache",
            ".tox",
        ],
    },
    ProjectType {
        id: "gradle",
        markers: &["build.gradle", "build.gradle.kts"],
        artifacts: &["build", ".gradle"],
    },
    ProjectType {
        id: "maven",
        markers: &["pom.xml"],
        artifacts: &["target"],
    },
    ProjectType {
        id: "swiftpm",
        markers: &["Package.swift"],
        artifacts: &[".build"],
    },
    ProjectType {
        id: "dart",
        markers: &["pubspec.yaml"],
        artifacts: &[".dart_tool", "build"],
    },
    ProjectType {
        id: "elixir",
        markers: &["mix.exs"],
        artifacts: &["_build", "deps"],
    },
    ProjectType {
        id: "cmake",
        markers: &["CMakeLists.txt"],
        artifacts: &["build", "cmake-build-debug", "cmake-build-release"],
    },
    ProjectType {
        id: "unity",
        markers: &["ProjectSettings/ProjectVersion.txt"],
        artifacts: &["Library", "Temp", "obj"],
    },
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectArtifact {
    #[serde(flatten)]
    pub candidate: Candidate,
    pub project: PathBuf,
    pub project_type: String,
    /// Days since anything at the project's top level (or its git index) changed.
    pub idle_days: u64,
    /// Whether the checkout's work has landed. Filled in by [`split_merged`]; `None` outside git.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git: Option<GitInfo>,
}

const SKIP_DIRS: &[&str] = &["Library", ".Trash", ".git", "Applications"];

fn newest_mtime(project: &Path, artifacts: &[&str]) -> i64 {
    let mut newest = 0;
    if let Ok(rd) = std::fs::read_dir(project) {
        for e in rd.filter_map(|e| e.ok()) {
            let name = e.file_name();
            if artifacts.iter().any(|a| name.to_string_lossy() == *a) {
                continue;
            }
            if let Ok(m) = e.metadata() {
                newest = newest.max(m.mtime());
            }
        }
    }
    for f in [".git/index", ".git/HEAD"] {
        if let Ok(m) = std::fs::metadata(project.join(f)) {
            newest = newest.max(m.mtime());
        }
    }
    newest
}

fn detect(dir: &Path) -> Vec<&'static ProjectType> {
    PROJECT_TYPES
        .iter()
        .filter(|t| t.markers.iter().any(|m| dir.join(m).exists()))
        .collect()
}

fn collect(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    out: &mut Vec<(PathBuf, &'static ProjectType, PathBuf)>,
) {
    let types = detect(dir);
    let mut artifact_names: Vec<&str> = Vec::new();
    for t in &types {
        for a in t.artifacts {
            let p = dir.join(a);
            if std::fs::symlink_metadata(&p)
                .map(|m| m.is_dir())
                .unwrap_or(false)
            {
                out.push((dir.to_path_buf(), *t, p));
                artifact_names.push(a);
            }
        }
    }
    if depth >= max_depth {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.filter_map(|e| e.ok()) {
        let Ok(ft) = e.file_type() else { continue };
        if !ft.is_dir() {
            continue;
        }
        let name = e.file_name().to_string_lossy().into_owned();
        if artifact_names.contains(&name.as_str())
            || SKIP_DIRS.contains(&name.as_str())
            || name == "node_modules"
        {
            continue;
        }
        if name.starts_with('.') {
            continue;
        }
        collect(&e.path(), depth + 1, max_depth, out);
    }
}

/// Lock files cargo holds in `target/[<triple>/]<profile>/` while it runs. Older versions
/// lock only the first; newer ones hold that one shared and split the work over the others.
const CARGO_LOCKS: &[&str] = &[".cargo-lock", ".cargo-build-lock", ".cargo-artifact-lock"];

fn cargo_is_building(target: &Path) -> bool {
    // Checking takes the lock for a moment. One directory can be listed under two project
    // types, and another disk-sweep may be running, so do not mistake a check for a build.
    static CHECKING: Mutex<()> = Mutex::new(());
    let _guard = CHECKING.lock().unwrap_or_else(|e| e.into_inner());
    (0..3).all(|attempt| {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(20));
        }
        cargo_lock_is_held(target)
    })
}

fn cargo_lock_is_held(target: &Path) -> bool {
    let locked = |dir: &Path| {
        CARGO_LOCKS.iter().any(|name| {
            std::fs::File::open(dir.join(name)).is_ok_and(|f| {
                // Exclusive, so that it also conflicts with shared holders. Closing releases it.
                let r = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
                r != 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock
            })
        })
    };
    // Triples and tools such as Miri add levels above the profile directory. Do not
    // descend into a profile itself: `build` and `incremental` can be huge.
    fn search(dir: &Path, levels: usize, locked: &dyn Fn(&Path) -> bool) -> bool {
        locked(dir)
            || levels > 0
                && !dir.join(".fingerprint").exists()
                && !dir.join(CARGO_LOCKS[0]).exists()
                && std::fs::read_dir(dir)
                    .into_iter()
                    .flatten()
                    .filter_map(|e| e.ok())
                    .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                    .any(|e| search(&e.path(), levels - 1, locked))
    }
    search(target, 3, &locked)
}

/// macOS shows the data volume both at `/` and here, and `canonicalize` keeps the prefix.
fn without_data_prefix(p: &Path) -> &Path {
    match p.strip_prefix("/System/Volumes/Data") {
        // Stay absolute: keep the slash before the rest.
        Ok(rest) if !rest.as_os_str().is_empty() => {
            let all = p.as_os_str().as_bytes();
            Path::new(OsStr::from_bytes(
                &all[all.len() - rest.as_os_str().len() - 1..],
            ))
        }
        _ => p,
    }
}

/// What is using `artifact`: cargo while it compiles, or programs started from inside it,
/// such as tests (cargo no longer holds its lock while those run). Programs that an
/// interpreter outside runs, such as a Node dev server, are not seen.
///
/// Without `running`, looks for programs itself, after checking the lock: the other way
/// round, a build that ends in between and starts its tests would be missed by both.
fn users_of(artifact: &Path, running: Option<&[PathBuf]>) -> Vec<String> {
    let mut users: Vec<String> = Vec::new();
    if artifact.file_name().is_some_and(|n| n == "target") && cargo_is_building(artifact) {
        users.push("cargo".into());
    }
    let now;
    let running = match running {
        Some(running) => running,
        None => {
            now = running_executables();
            &now
        }
    };
    if let Ok(real) = artifact.canonicalize() {
        let real = without_data_prefix(&real);
        users.extend(
            running
                .iter()
                .filter(|exe| without_data_prefix(exe).starts_with(real))
                .filter_map(|exe| Some(exe.file_name()?.to_string_lossy().into_owned())),
        );
    }
    users.sort();
    users.dedup();
    users
}

/// Checks for users last: measuring the size can take long enough for one to start.
fn to_candidate(
    project: &Path,
    t: &ProjectType,
    artifact: &Path,
    home: &Path,
    running: Option<&[PathBuf]>,
) -> ProjectArtifact {
    let (bytes, _) = size_of(artifact);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let idle_days = ((now - newest_mtime(project, t.artifacts)).max(0) / 86400) as u64;
    let name = artifact
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let users = users_of(artifact, running);
    ProjectArtifact {
        candidate: Candidate {
            rule_id: format!("project:{}:{}", t.id, name),
            title: format!("{} build output `{}`", t.id, name),
            path: artifact.to_path_buf(),
            bytes,
            kind: Kind::BuildArtifact,
            login_risk: LoginRisk::None,
            regenerable: true,
            action: Action::Delete,
            status: if users.is_empty() {
                CandidateStatus::Ready
            } else {
                CandidateStatus::BlockedRunning { apps: users }
            },
            note: None,
            home: home.to_path_buf(),
        },
        project: project.to_path_buf(),
        project_type: t.id.into(),
        idle_days,
        git: None,
    }
}

/// Find build artifacts under `root`. `min_idle_days` filters out projects touched recently.
pub fn find(root: &Path, max_depth: usize, min_idle_days: u64) -> Vec<ProjectArtifact> {
    let mut raw = Vec::new();
    collect(root, 0, max_depth, &mut raw);
    let running = running_executables();
    let mut v: Vec<ProjectArtifact> = raw
        .par_iter()
        .map(|(proj, t, art)| to_candidate(proj, t, art, root, Some(&running)))
        .filter(|a| a.idle_days >= min_idle_days)
        .collect();
    v.sort_by_key(|x| std::cmp::Reverse(x.candidate.bytes));
    v
}

/// Ask git about each checkout and split into (merged into the default branch, the rest).
pub fn split_merged(mut v: Vec<ProjectArtifact>) -> (Vec<ProjectArtifact>, Vec<ProjectArtifact>) {
    // One checkout can hold many projects, so ask git once per checkout.
    let roots: Vec<Option<PathBuf>> = v.iter().map(|a| git::checkout_root(&a.project)).collect();
    let mut unique: Vec<&PathBuf> = roots.iter().flatten().collect();
    unique.sort();
    unique.dedup();
    let info: HashMap<&PathBuf, GitInfo> = unique
        .into_par_iter()
        .map(|r| (r, git::inspect(r)))
        .collect();
    for (a, r) in v.iter_mut().zip(&roots) {
        a.git = r.as_ref().and_then(|r| info.get(r).cloned());
        if let Some(g) = &mut a.git {
            if g.state == MergeState::Merged && !git::is_tracked(&a.project) {
                g.state = MergeState::Unknown;
            }
        }
    }
    v.into_iter().partition(|a| {
        a.git
            .as_ref()
            .is_some_and(|g| g.state == MergeState::Merged)
    })
}

/// Re-derive a project artifact candidate for one path, used when applying a plan.
pub fn revalidate(path: &Path, rule_id: &str) -> Option<Candidate> {
    let project = path.parent()?;
    let name = path.file_name()?.to_string_lossy().into_owned();
    detect(project)
        .into_iter()
        .find(|t| {
            t.artifacts.contains(&name.as_str()) && rule_id == format!("project:{}:{}", t.id, name)
        })
        .map(|t| to_candidate(project, t, path, project, None).candidate)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_rust_and_node_artifacts() {
        let d = std::env::temp_dir().join(format!("ds-proj-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("a/target/debug")).unwrap();
        std::fs::write(d.join("a/Cargo.toml"), "").unwrap();
        std::fs::create_dir_all(d.join("b/node_modules/x/node_modules")).unwrap();
        std::fs::write(d.join("b/package.json"), "{}").unwrap();
        std::fs::create_dir_all(d.join("c/target")).unwrap(); // no marker: ignored
        let found = find(&d, 4, 0);
        let mut ids: Vec<_> = found.iter().map(|a| a.candidate.rule_id.clone()).collect();
        ids.sort();
        assert_eq!(ids, ["project:node:node_modules", "project:rust:target"]);
        assert!(revalidate(&d.join("a/target"), "project:rust:target").is_some());
        assert!(revalidate(&d.join("c/target"), "project:rust:target").is_none());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn merged_only_keeps_unfinished_checkouts() {
        use crate::git::tests::{merge_topic, repo};
        let d = repo("find");
        let (merged, rest) = split_merged(find(&d, 2, 0));
        assert!(merged.is_empty());
        assert_eq!(rest[0].git.as_ref().unwrap().state, MergeState::Unmerged);
        merge_topic(&d);
        let (merged, rest) = split_merged(find(&d, 2, 0));
        assert_eq!((merged.len(), rest.len()), (1, 0));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn artifact_is_blocked_while_a_program_in_it_runs() {
        // This test itself runs from a cargo target directory.
        let exe = std::env::current_exe().unwrap();
        let dir = exe.parent().unwrap();
        let name = exe.file_name().unwrap().to_string_lossy().into_owned();
        assert!(users_of(dir, None).contains(&name));
        let data = Path::new("/System/Volumes/Data").join(dir.strip_prefix("/").unwrap());
        if data.exists() {
            assert!(users_of(&data, None).contains(&name));
        }
        let empty = std::env::temp_dir().join(format!("ds-idle-{}", std::process::id()));
        std::fs::create_dir_all(&empty).unwrap();
        assert!(users_of(&empty, None).is_empty());
        std::fs::remove_dir_all(&empty).unwrap();
    }

    #[test]
    fn target_is_blocked_while_cargo_holds_its_lock() {
        let d = std::env::temp_dir().join(format!("ds-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        for (case, (file, mode)) in [
            ("debug/.cargo-lock", libc::LOCK_EX),
            ("debug/.cargo-lock", libc::LOCK_SH),
            ("some-triple/release/.cargo-build-lock", libc::LOCK_EX),
            ("miri/some-triple/debug/.cargo-lock", libc::LOCK_EX),
        ]
        .into_iter()
        .enumerate()
        {
            // A git started by another test can briefly inherit a lock, so never reuse a file.
            let target = d.join(case.to_string()).join("target");
            let path = target.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let f = std::fs::File::create(path).unwrap();
            assert!(!cargo_is_building(&target));
            assert_eq!(unsafe { libc::flock(f.as_raw_fd(), mode) }, 0);
            assert!(cargo_is_building(&target), "{file}");
            // The same directory can also be listed as Maven output.
            let maven = PROJECT_TYPES.iter().find(|t| t.id == "maven").unwrap();
            let c = to_candidate(&d, maven, &target, &d, Some(&[])).candidate;
            assert_ne!(c.status, CandidateStatus::Ready);
        }
        std::fs::remove_dir_all(&d).unwrap();
    }
}
