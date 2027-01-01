//! Build-artifact discovery in project trees, in the style of kondo / npkill:
//! a marker file identifies the project type, which names the directories that are
//! safe to delete because the build regenerates them.

use crate::git::{self, GitFiles, GitInfo, MergeState};
use crate::guard::{Guard, Scope};
use crate::host::{Gh, HostInfo};
use crate::model::{Action, Candidate, CandidateStatus, Kind, LoginRisk};
use crate::outlook::{self, Outlook, ProjectFacts};
use crate::platform::running_executables;
use crate::scan::{days_since, measure, measure_since, Links, Measured, Removals};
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
    /// Days since any file in the artifact was read, written or linked; `None` if unknown.
    pub artifact_unused_days: Option<u64>,
    /// The time behind `artifact_unused_days`.
    #[serde(skip)]
    pub last_used: Option<i64>,
    /// When any directory in the artifact last changed, in nanoseconds. Not a sign of use.
    #[serde(skip)]
    pub dirs_modified_ns: Option<i64>,
    /// Part of the artifact or of the project could not be read.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unreadable: bool,
    /// macOS protects something inside the artifact, so it was not measured. `apply` never
    /// deletes that.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub protected_inside: bool,
    /// Another file system is mounted inside the artifact. `apply` never deletes that.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub other_filesystem: bool,
    /// There is a git repository inside the artifact. `apply` never deletes that.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub repository_inside: bool,
    /// What the checkout knows about files in the artifact. Filled in by [`judge`].
    #[serde(skip)]
    pub git_files: Option<GitFiles>,
    /// git was kept from looking, because it could open a protected location. Filled in by
    /// [`judge`].
    #[serde(skip)]
    pub git_not_asked: bool,
    /// State of the checkout. Filled in by [`judge`]; `None` outside git.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub git: Option<GitInfo>,
    /// What the repository's host said. `None` unless asked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<HostInfo>,
}

const SKIP_DIRS: &[&str] = &["Library", ".Trash", ".git", "Applications"];

fn newest_mtime(scope: &Scope, project: &Path, artifacts: &[&str]) -> i64 {
    let mut newest = 0;
    if let Ok(rd) = scope.read_dir(project) {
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
    // In linked worktrees `.git` is a file that says where the real directory is.
    let dot_git = project.join(".git");
    let guard = scope.guard();
    let git_dir = guard
        .read_to_string(&dot_git)
        .ok()
        .and_then(|s| Some(project.join(s.strip_prefix("gitdir: ")?.trim_end())))
        .unwrap_or(dot_git);
    for f in ["index", "HEAD"] {
        let f = git_dir.join(f);
        if guard.enter(&f).is_err() {
            continue;
        }
        if let Ok(m) = std::fs::metadata(f) {
            newest = newest.max(m.mtime());
        }
    }
    newest
}

/// `dir`: reached from `scope` without following links.
fn detect(scope: &Scope, dir: &Path) -> Vec<&'static ProjectType> {
    PROJECT_TYPES
        .iter()
        .filter(|t| t.markers.iter().any(|m| scope.exists(dir, m)))
        .collect()
}

fn collect(
    scope: &Scope,
    dir: &Path,
    depth: usize,
    max_depth: usize,
    out: &mut Vec<(PathBuf, &'static ProjectType, PathBuf)>,
) {
    if scope.blocked(dir).is_some() {
        // Only takes note of it.
        let _ = scope.read_dir(dir);
        return;
    }
    let types = detect(scope, dir);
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
    let Ok(rd) = scope.read_dir(dir) else {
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
        collect(scope, &e.path(), depth + 1, max_depth, out);
    }
}

/// Lock files cargo holds in `target/[<triple>/]<profile>/` while it runs. Older versions
/// lock only the first; newer ones hold that one shared and split the work over the others.
const CARGO_LOCKS: &[&str] = &[".cargo-lock", ".cargo-build-lock", ".cargo-artifact-lock"];

fn cargo_is_building(scope: &Scope, target: &Path) -> bool {
    // Checking takes the lock for a moment. One directory can be listed under two project
    // types, and another disk-sweep may be running, so do not mistake a check for a build.
    static CHECKING: Mutex<()> = Mutex::new(());
    let _guard = CHECKING.lock().unwrap_or_else(|e| e.into_inner());
    (0..3).all(|attempt| {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(20));
        }
        cargo_lock_is_held(scope, target)
    })
}

fn cargo_lock_is_held(scope: &Scope, target: &Path) -> bool {
    let locked = |dir: &Path| {
        CARGO_LOCKS.iter().any(|name| {
            let lock = dir.join(name);
            let Ok(f) = scope.guard().open(&lock) else {
                // A link into a protected location cannot be checked, so it may be held.
                return scope.guard().try_enter(&lock).is_err();
            };
            // Exclusive, so that it also conflicts with shared holders. Closing releases it.
            let r = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            r != 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock
        })
    };
    // Triples and tools such as Miri add levels above the profile directory. Do not
    // descend into a profile itself: `build` and `incremental` can be huge.
    fn search(scope: &Scope, dir: &Path, levels: usize, locked: &dyn Fn(&Path) -> bool) -> bool {
        locked(dir)
            || levels > 0
                && !scope.exists(dir, ".fingerprint")
                && !scope.exists(dir, CARGO_LOCKS[0])
                && scope
                    .read_dir(dir)
                    .into_iter()
                    .flatten()
                    .filter_map(|e| e.ok())
                    .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                    .any(|e| search(scope, &e.path(), levels - 1, locked))
    }
    search(scope, target, 3, &locked)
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
fn users_of(scope: &Scope, artifact: &Path, running: Option<&[PathBuf]>) -> Vec<String> {
    let mut users: Vec<String> = Vec::new();
    if artifact.file_name().is_some_and(|n| n == "target") && cargo_is_building(scope, artifact) {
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
    if let Ok(real) = scope.guard().canonicalize(artifact) {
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

fn status(scope: &Scope, artifact: &Path, running: Option<&[PathBuf]>) -> CandidateStatus {
    let users = users_of(scope, artifact, running);
    if users.is_empty() {
        CandidateStatus::Unblocked
    } else {
        CandidateStatus::BlockedRunning { apps: users }
    }
}

fn status_of(scope: &Scope, a: &ProjectArtifact, running: Option<&[PathBuf]>) -> CandidateStatus {
    if a.protected_inside {
        return CandidateStatus::Unreadable {
            hint: outlook::PROTECTED.into(),
        };
    }
    status(scope, &a.candidate.path, running)
}

/// Everything but the status: check for users last, since measuring the size can take long
/// enough for one to start. `before`: see [`measure_since`]. Also returns the files with
/// several links.
fn describe(
    scope: &Scope,
    project: &Path,
    t: &ProjectType,
    artifact: &Path,
    home: &Path,
    before: Option<&Removals>,
) -> (ProjectArtifact, Links) {
    // Below `project`, which was reached without links.
    let m = match scope.guard().enter(artifact) {
        Ok(s) => measure_since(&s, before),
        Err(_) => Measured::left_out(),
    };
    let idle_days = days_since(newest_mtime(scope, project, t.artifacts));
    let name = artifact
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let a = ProjectArtifact {
        candidate: Candidate {
            rule_id: format!("project:{}:{}", t.id, name),
            title: format!("{} build output `{}`", t.id, name),
            path: artifact.to_path_buf(),
            bytes: m.bytes,
            kind: Kind::BuildArtifact,
            login_risk: LoginRisk::None,
            regenerable: true,
            action: Action::Delete,
            status: CandidateStatus::Unblocked,
            note: None,
            outlook: None,
            home: home.to_path_buf(),
        },
        project: project.to_path_buf(),
        project_type: t.id.into(),
        idle_days,
        artifact_unused_days: m.last_used.map(days_since),
        last_used: m.last_used,
        dirs_modified_ns: m.dirs_modified_ns,
        unreadable: m.denied.is_some() || scope.read_dir(project).is_err(),
        protected_inside: m.protected,
        other_filesystem: m.other_filesystem,
        repository_inside: m.repository,
        git_files: None,
        git_not_asked: false,
        git: None,
        host: None,
    };
    (a, m.links)
}

/// Find build artifacts under `root`. `min_idle_days` filters out projects touched recently.
pub fn find(scope: &Scope, max_depth: usize, min_idle_days: u64) -> Vec<ProjectArtifact> {
    let mut raw = Vec::new();
    let root = scope.path();
    collect(scope, root, 0, max_depth, &mut raw);
    let running = running_executables();
    let mut v: Vec<ProjectArtifact> = raw
        .par_iter()
        .map(|(proj, t, art)| {
            let (mut a, _) = describe(scope, proj, t, art, root, None);
            a.candidate.status = status_of(scope, &a, Some(&running));
            a
        })
        .filter(|a| a.idle_days >= min_idle_days)
        .collect();
    v.sort_by_key(|x| std::cmp::Reverse(x.candidate.bytes));
    v
}

/// Ask git about each checkout, and its host if `host` is given, and fill in the outlooks.
/// From `stale_days` without use on, a project counts as no longer used.
pub fn judge(guard: &Guard, v: &mut [ProjectArtifact], stale_days: u64, host: Option<&Gh>) {
    judge_with(guard, v, stale_days, &|root, git| {
        host.filter(|_| git.has_remote == Some(true))
            .map(|h| h.inspect(guard, root, git))
    });
}

fn judge_with(
    guard: &Guard,
    v: &mut [ProjectArtifact],
    stale_days: u64,
    ask: &(dyn Fn(&Path, &GitInfo) -> Option<HostInfo> + Sync),
) {
    // One checkout can hold many projects, so ask git once per checkout.
    let roots: Vec<Option<PathBuf>> = v
        .iter()
        .map(|a| git::checkout_root(guard, &a.project))
        .collect();
    let mut unique: Vec<&PathBuf> = roots.iter().flatten().collect();
    unique.sort();
    unique.dedup();
    let info: HashMap<&PathBuf, (GitInfo, Option<HostInfo>)> = unique
        .into_par_iter()
        .map(|r| {
            let git = git::inspect(guard, r);
            let said = ask(r, &git);
            (r, (git, said))
        })
        .collect();
    v.par_iter_mut().zip(&roots).for_each(|(a, r)| {
        a.git_not_asked = git::is_out_of_reach(guard, &a.project);
        if let Some((git, said)) = r.as_ref().and_then(|r| info.get(r)) {
            let tracked = git::is_tracked(guard, &a.project);
            a.git = Some(seen_from_project(git.clone(), tracked));
            a.host = said.clone().filter(|_| tracked);
            a.git_files = git::files_in(guard, &a.candidate.path);
        }
        let facts = ProjectFacts {
            idle_days: a.idle_days,
            artifact_unused_days: a.artifact_unused_days,
            stale_days,
            unmeasured: if a.other_filesystem {
                Some(outlook::OTHER_FILESYSTEM)
            } else if a.repository_inside {
                Some(outlook::REPOSITORY)
            } else {
                (a.unreadable || a.protected_inside).then_some(outlook::UNREADABLE)
            },
            git: a.git.as_ref(),
            git_files: a.git_files.as_ref().map(GitFiles::any),
            host: a.host.as_ref(),
        };
        a.candidate.outlook = Some(outlook::for_project(&a.candidate, &facts));
    });
}

/// What an artifact was judged on when it went into a plan, to compare with when applying.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Basis {
    pub stale_days: u64,
    /// When any file in it was last read, written or linked.
    pub last_used: Option<i64>,
    /// When any directory in it last changed, in nanoseconds.
    #[serde(default)]
    pub dirs_modified_ns: Option<i64>,
    #[serde(default)]
    pub git_files: Option<GitFiles>,
    pub git: Option<GitInfo>,
    /// git was kept from looking, so `git` and `git_files` say nothing. Plans from before this
    /// was recorded do not have it; git was always asked for those.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub git_not_asked: bool,
    pub host: Option<HostInfo>,
}

impl Basis {
    pub fn new(a: &ProjectArtifact, stale_days: u64) -> Self {
        Self {
            stale_days,
            last_used: a.last_used,
            dirs_modified_ns: a.dirs_modified_ns,
            git_files: a.git_files.clone(),
            git: a.git.clone(),
            git_not_asked: a.git_not_asked,
            host: a.host.clone(),
        }
    }
}

/// The checkout around an untracked project does not say whether that project is finished.
fn seen_from_project(git: GitInfo, tracked: bool) -> GitInfo {
    if tracked {
        return git;
    }
    GitInfo {
        state: match git.state {
            MergeState::Merged => MergeState::Unknown,
            other => other,
        },
        has_remote: None,
        // The project itself may be what is untracked.
        uncommitted: git.uncommitted.filter(|u| *u),
        unpushed: None,
        ..git
    }
}

/// A folder with sources that may exist nowhere else. For the human to look at: it is not
/// a candidate and cannot be put into a plan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalFolder {
    pub path: PathBuf,
    pub bytes: u64,
    /// Days since the contents of any file in it changed.
    pub idle_days: u64,
    pub outlook: Outlook,
}

/// The topmost projects and git repositories, without looking inside them.
fn collect_folders(scope: &Scope, dir: &Path, depth: usize, skip: &Path, out: &mut Vec<PathBuf>) {
    // Dotfiles kept in git, or a stray package.json, do not make the home one project.
    if dir != skip
        && scope.blocked(dir).is_none()
        && (git::has_dot_git(scope.guard(), dir) || !detect(scope, dir).is_empty())
    {
        out.push(dir.to_path_buf());
        return;
    }
    if depth == 0 {
        return;
    }
    for e in scope.read_dir(dir).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if e.file_type().is_ok_and(|t| t.is_dir())
            && !name.starts_with('.')
            && !SKIP_DIRS.contains(&name.as_str())
        {
            collect_folders(scope, &e.path(), depth - 1, skip, out);
        }
    }
}

/// Folders without a remote whose files have not changed for `stale_days`.
pub fn local_folders(
    scope: &Scope,
    max_depth: usize,
    stale_days: u64,
    home: &Path,
) -> Vec<LocalFolder> {
    let mut folders = Vec::new();
    let guard = scope.guard();
    collect_folders(scope, scope.path(), max_depth, home, &mut folders);
    let mut v: Vec<LocalFolder> = folders
        .into_par_iter()
        .filter_map(|path| {
            let in_git = git::has_dot_git(guard, &path)
                || git::is_tracked(guard, &path)
                || git::is_out_of_reach(guard, &path);
            let has_remote = git::has_remote(guard, &path).filter(|_| in_git);
            // Without the size first, which takes the longest.
            outlook::for_local_folder(in_git, has_remote, u64::MAX, stale_days)?;
            let m = measure(&guard.enter(&path).ok()?);
            let idle_days = days_since(m.last_modified?);
            let outlook = outlook::for_local_folder(in_git, has_remote, idle_days, stale_days)?;
            Some(LocalFolder {
                path,
                bytes: m.bytes,
                idle_days,
                outlook,
            })
        })
        .collect();
    v.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)));
    v
}

/// Split judged artifacts into (merged into the default branch, the rest).
pub fn split_merged(v: Vec<ProjectArtifact>) -> (Vec<ProjectArtifact>, Vec<ProjectArtifact>) {
    v.into_iter().partition(|a| {
        a.git
            .as_ref()
            .is_some_and(|g| g.state == MergeState::Merged)
    })
}

/// Look at one artifact again, right before deleting it. The host is not asked again: what it
/// said for the plan counts as long as the same commit and branch are checked out.
/// `before`: see [`measure_since`]. Also returns the artifact's files with several links.
pub fn revalidate(
    guard: &Guard,
    path: &Path,
    rule_id: &str,
    basis: Option<&Basis>,
    before: Option<&Removals>,
) -> Option<(ProjectArtifact, Links)> {
    let project = path.parent()?;
    let name = path.file_name()?.to_string_lossy().into_owned();
    let scope = guard.enter(project).ok()?;
    detect(&scope, project)
        .into_iter()
        .find(|t| {
            t.artifacts.contains(&name.as_str()) && rule_id == format!("project:{}:{}", t.id, name)
        })
        .map(|t| {
            let (a, links) = describe(&scope, project, t, path, project, before);
            let mut a = [a];
            let stale_days = basis.map_or(outlook::STALE_DAYS, |b| b.stale_days);
            judge_with(guard, &mut a, stale_days, &|_, now| {
                let basis = basis?;
                let said = basis.host.clone()?;
                let same = |then| outlook::same_checkout(then, now);
                Some(if basis.git.as_ref().is_some_and(same) {
                    said
                } else {
                    HostInfo::unknown("something else is checked out since the host was asked")
                })
            });
            let [mut a] = a;
            // Last, because the history takes a while to read.
            a.candidate.status = status_of(&scope, &a, None);
            (a, links)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::tests::{open_guard, scope};
    use crate::outlook::Verdict;

    #[test]
    fn finds_rust_and_node_artifacts() {
        let d = std::env::temp_dir().join(format!("ds-proj-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("a/target/debug")).unwrap();
        std::fs::write(d.join("a/Cargo.toml"), "").unwrap();
        std::fs::create_dir_all(d.join("b/node_modules/x/node_modules")).unwrap();
        std::fs::write(d.join("b/package.json"), "{}").unwrap();
        std::fs::create_dir_all(d.join("c/target")).unwrap(); // no marker: ignored
        let found = find(&scope(&d), 4, 0);
        let mut ids: Vec<_> = found.iter().map(|a| a.candidate.rule_id.clone()).collect();
        ids.sort();
        assert_eq!(ids, ["project:node:node_modules", "project:rust:target"]);
        assert!(revalidate(
            open_guard(),
            &d.join("a/target"),
            "project:rust:target",
            None,
            None
        )
        .is_some());
        assert!(revalidate(
            open_guard(),
            &d.join("c/target"),
            "project:rust:target",
            None,
            None
        )
        .is_none());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn merged_only_keeps_unfinished_checkouts() {
        use crate::git::tests::{merge_topic, repo};
        let d = repo("find");
        let judged = || {
            let mut v = find(&scope(&d), 2, 0);
            judge(open_guard(), &mut v, outlook::STALE_DAYS, None);
            v
        };
        let (merged, rest) = split_merged(judged());
        assert!(merged.is_empty());
        assert_eq!(rest[0].git.as_ref().unwrap().state, MergeState::Unmerged);
        merge_topic(&d);
        let (merged, rest) = split_merged(judged());
        assert_eq!((merged.len(), rest.len()), (1, 0));
        std::fs::remove_dir_all(&d).unwrap();
    }

    fn verdict(d: &Path, stale_days: u64, host: Option<&Gh>) -> Verdict {
        let mut v = find(&scope(d), 2, 0);
        judge(open_guard(), &mut v, stale_days, host);
        v[0].candidate.outlook.as_ref().unwrap().verdict
    }

    #[test]
    fn verdict_follows_the_checkout() {
        use crate::git::tests::{repo, run};
        let d = repo("verdict");
        let stale = outlook::STALE_DAYS;
        // No remote. A limit of 0 days makes everything count as unused.
        assert_eq!(verdict(&d, stale, None), Verdict::Keep);
        assert_eq!(verdict(&d, 0, None), Verdict::Ask);
        run(&d, &["remote", "add", "origin", "https://github.com/o/r"]);
        // `topic` is not pushed.
        assert_eq!(verdict(&d, 0, None), Verdict::Keep);
        run(&d, &["update-ref", "refs/remotes/origin/topic", "topic"]);
        assert_eq!(verdict(&d, 0, None), Verdict::Delete);
        assert_eq!(verdict(&d, stale, None), Verdict::Keep);
        // An untracked project inside, which also makes the checkout dirty.
        std::fs::create_dir_all(d.join("new/target")).unwrap();
        std::fs::write(d.join("new/Cargo.toml"), "").unwrap();
        assert_eq!(verdict(&d, 0, None), Verdict::Keep);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn unreadable_parts_are_not_taken_for_unused() {
        use crate::git::tests::{merge_topic, repo, run};
        use std::os::unix::fs::PermissionsExt;
        if crate::platform::is_root() {
            return; // Root can read everything.
        }
        let d = repo("unreadable");
        run(&d, &["remote", "add", "origin", "https://github.com/o/r"]);
        merge_topic(&d);
        assert_eq!(verdict(&d, 0, None), Verdict::Delete);
        let secret = d.join("target/secret");
        std::fs::create_dir(&secret).unwrap();
        let mode = |m| std::fs::set_permissions(&secret, PermissionsExt::from_mode(m)).unwrap();
        mode(0o000);
        assert_eq!(verdict(&d, 0, None), Verdict::Ask);
        mode(0o755);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn verdict_follows_the_host() {
        use crate::git::tests::{repo, run};
        use crate::host::tests::fake_gh;
        let d = repo("host");
        run(&d, &["remote", "add", "origin", "https://github.com/o/r"]);
        run(&d, &["update-ref", "refs/remotes/origin/topic", "topic"]);
        let about = |archived: bool| {
            format!(
                r#"{{"archived":{archived},"fork":false,"default_branch":"main","owner":{{"login":"o"}}}}"#
            )
        };
        let open = r#"[{"state":"open","merged_at":null,"head":{"sha":"x"}}]"#;
        let stale = outlook::STALE_DAYS;
        for (tag, about, pulls, recent, old) in [
            ("v1", about(true), "[]", Verdict::Delete, Verdict::Delete),
            ("v2", about(false), "[]", Verdict::Keep, Verdict::Delete),
            ("v3", about(false), open, Verdict::Keep, Verdict::Keep),
            ("v4", String::new(), "", Verdict::Keep, Verdict::Ask),
        ] {
            let (gh, dir) = fake_gh(tag, &about, pulls);
            assert_eq!(verdict(&d, stale, Some(&gh)), recent, "{tag}");
            assert_eq!(verdict(&d, 0, Some(&gh)), old, "{tag}");
            std::fs::remove_dir_all(&dir).unwrap();
        }
        // Asked, but gh is not installed.
        assert_eq!(verdict(&d, 0, Some(&Gh::missing())), Verdict::Ask);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn lists_folders_without_a_remote() {
        use crate::git::tests::{repo, run};
        let d = repo("folders");
        let list = |home: &Path| local_folders(&scope(&d), 3, 0, home);
        assert_eq!(list(Path::new("/")).len(), 1);
        assert!(local_folders(&scope(&d), 3, 1, Path::new("/")).is_empty());
        run(&d, &["remote", "add", "origin", "https://github.com/o/r"]);
        assert!(list(Path::new("/")).is_empty());
        // The home itself is not a project, but untracked projects inside it are.
        std::fs::create_dir_all(d.join("plain")).unwrap();
        std::fs::write(d.join("plain/package.json"), "{}").unwrap();
        let found = list(&d);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].path, d.join("plain"));
        assert_eq!(found[0].outlook.verdict, Verdict::Ask);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn linked_worktrees_are_as_recent_as_their_index() {
        use crate::git::tests::{repo, run};
        let d = repo("linked");
        run(&d, &["worktree", "add", "-q", "wt", "main"]);
        let wt = d.join("wt");
        let old = std::time::SystemTime::now() - Duration::from_secs(90 * 86400);
        for f in ["Cargo.toml", ".gitignore", ".git"] {
            std::fs::File::open(wt.join(f))
                .unwrap()
                .set_modified(old)
                .unwrap();
        }
        assert_eq!(days_since(newest_mtime(&scope(&wt), &wt, &["target"])), 0);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn artifact_is_blocked_while_a_program_in_it_runs() {
        // This test itself runs from a cargo target directory.
        let exe = std::env::current_exe().unwrap();
        let dir = exe.parent().unwrap();
        let name = exe.file_name().unwrap().to_string_lossy().into_owned();
        assert!(users_of(&scope(dir), dir, None).contains(&name));
        let data = Path::new("/System/Volumes/Data").join(dir.strip_prefix("/").unwrap());
        if data.exists() {
            assert!(users_of(&scope(&data), &data, None).contains(&name));
        }
        let empty = std::env::temp_dir().join(format!("ds-idle-{}", std::process::id()));
        std::fs::create_dir_all(&empty).unwrap();
        assert!(users_of(&scope(&empty), &empty, None).is_empty());
        std::fs::remove_dir_all(&empty).unwrap();
    }

    #[test]
    fn target_is_blocked_when_its_lock_cannot_be_checked() {
        let d = std::env::temp_dir().join(format!("ds-lock-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let d = {
            std::fs::create_dir_all(d.join("home/Documents")).unwrap();
            d.canonicalize().unwrap()
        };
        let target = d.join("home/code/target");
        std::fs::create_dir_all(target.join("debug")).unwrap();
        std::fs::write(d.join("home/Documents/lock"), "").unwrap();
        let guard = crate::guard::Guard::new(crate::guard::Os::MacOs, &d.join("home"), &[], false);
        assert!(!cargo_is_building(&guard.enter(&target).unwrap(), &target));
        let link = target.join("debug/.cargo-lock");
        std::os::unix::fs::symlink(d.join("home/Documents/lock"), link).unwrap();
        assert!(cargo_is_building(&guard.enter(&target).unwrap(), &target));
        std::fs::remove_dir_all(&d).unwrap();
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
            assert!(!cargo_is_building(&scope(&target), &target));
            assert_eq!(unsafe { libc::flock(f.as_raw_fd(), mode) }, 0);
            assert!(cargo_is_building(&scope(&target), &target), "{file}");
            // The same directory can also be listed as Maven output.
            let maven = PROJECT_TYPES.iter().find(|t| t.id == "maven").unwrap();
            assert!(maven.artifacts.contains(&"target"));
            assert_ne!(
                status(&scope(&target), &target, Some(&[])),
                CandidateStatus::Unblocked
            );
        }
        std::fs::remove_dir_all(&d).unwrap();
    }
}
