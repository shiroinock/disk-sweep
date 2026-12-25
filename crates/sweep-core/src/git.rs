//! Whether the work in a git checkout has already landed on the default branch.
//! Read-only and offline: it only looks at refs that were fetched earlier.

use crate::platform::find_program;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MergeState {
    /// The branch has commits made here, a merge commit brought them into the default
    /// branch, and the tree is clean.
    Merged,
    /// HEAD is not in the default branch. Squash and rebase merges also end up here.
    Unmerged,
    /// Everything here is in the default branch, but nothing shows that work was done and
    /// finished on this branch: it may have just been created.
    NoOwnCommits,
    /// The default branch, or one like `develop` that lives on after each merge.
    LongLived,
    /// No branch is checked out.
    Detached,
    /// There are uncommitted or untracked files.
    Dirty,
    /// git is missing, refused to run, there is no default branch to compare with, or
    /// submodules are involved.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitInfo {
    pub state: MergeState,
    /// `None` when HEAD is detached.
    pub branch: Option<String>,
    /// The ref HEAD was compared with, e.g. `origin/main`.
    pub base: Option<String>,
}

/// The checkout containing `dir`. `.git` is a file in linked worktrees.
pub fn checkout_root(dir: &Path) -> Option<PathBuf> {
    // Relative roots and symlinks hide the real parents.
    dir.canonicalize()
        .ok()?
        .ancestors()
        .find(|d| d.join(".git").exists())
        .map(Path::to_path_buf)
}

/// Runs git in `dir`; `None` if it could not run or exited with an error.
///
/// Repositories are not trusted: listing them must not run commands from their config.
fn git_with(dir: &Path, config: &[(String, &str)], args: &[&str]) -> Option<String> {
    let mut cmd = Command::new(find_program("git", &[])?);
    cmd.arg("-C")
        .arg(dir)
        .args(["-c", "core.fsmonitor=false"])
        .args(args)
        // Keep `status` from rewriting the index, whose mtime feeds `idle_days`.
        .env("GIT_OPTIONAL_LOCKS", "0")
        // Stay offline in partial clones.
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_CONFIG_COUNT", config.len().to_string())
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE");
    // Unlike `-c`, this accepts keys that contain `=`.
    for (i, (key, value)) in config.iter().enumerate() {
        cmd.env(format!("GIT_CONFIG_KEY_{i}"), key)
            .env(format!("GIT_CONFIG_VALUE_{i}"), value);
    }
    let out = cmd.output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim_end().to_string())
}

fn git(dir: &Path, args: &[&str]) -> Option<String> {
    git_with(dir, &[], args)
}

/// Settings that turn off every configured content filter, which `status` would run.
fn without_filters(root: &Path) -> Option<Vec<(String, &'static str)>> {
    let keys = git(root, &["config", "--null", "--name-only", "--list"])?;
    let mut drivers: Vec<&str> = keys
        .split('\0')
        .filter(|k| k.starts_with("filter."))
        .filter_map(|k| k.rsplit_once('.').map(|(driver, _)| driver))
        .collect();
    drivers.sort();
    drivers.dedup();
    Some(
        drivers
            .into_iter()
            .flat_map(|d| {
                [("clean", ""), ("process", ""), ("required", "false")]
                    .map(|(k, v)| (format!("{d}.{k}"), v))
            })
            .collect(),
    )
}

fn default_branch(root: &Path) -> Option<String> {
    git(
        root,
        &["symbolic-ref", "-q", "--short", "refs/remotes/origin/HEAD"],
    )
    .into_iter()
    .chain(["origin/main".to_string(), "origin/master".to_string()])
    .find(|r| {
        let full = format!("refs/remotes/{r}");
        git(root, &["rev-parse", "-q", "--verify", &full]).is_some()
    })
}

pub fn inspect(root: &Path) -> GitInfo {
    let base = default_branch(root);
    let branch = git(root, &["symbolic-ref", "-q", "--short", "HEAD"]);
    let state = match (&base, &branch) {
        (None, _) => MergeState::Unknown,
        (_, None) => MergeState::Detached,
        (Some(base), Some(branch)) => {
            merge_state(root, base, branch).unwrap_or(MergeState::Unknown)
        }
    };
    GitInfo {
        state,
        branch,
        base,
    }
}

fn is_long_lived(branch: &str, base: &str) -> bool {
    const NAMES: &[&str] = &[
        "main",
        "master",
        "trunk",
        "develop",
        "development",
        "dev",
        "next",
        "staging",
        "production",
        "release",
    ];
    base.strip_prefix("origin/") == Some(branch)
        || NAMES.contains(&branch)
        || branch.starts_with("release/")
        || branch.starts_with("release-")
}

fn merge_state(root: &Path, base: &str, branch: &str) -> Option<MergeState> {
    // `status` would run git inside submodules with their own config, and a submodule's
    // state says nothing about the project that contains it.
    let superproject = git(root, &["rev-parse", "--show-superproject-working-tree"])?;
    if root.join(".gitmodules").exists() || !superproject.is_empty() {
        return Some(MergeState::Unknown);
    }
    if is_long_lived(branch, base) {
        return Some(MergeState::LongLived);
    }
    // Set the mode here: `status.showUntrackedFiles=no` would hide unfinished work.
    let status = [
        "status",
        "--porcelain",
        "--untracked-files=normal",
        "--ignore-submodules=dirty",
    ];
    if !git_with(root, &without_filters(root)?, &status)?.is_empty() {
        return Some(MergeState::Dirty);
    }
    let base = format!("refs/remotes/{base}");
    let ahead = git(root, &["rev-list", "--count", &format!("{base}..HEAD")])?;
    if ahead != "0" {
        return Some(MergeState::Unmerged);
    }
    let head = git(root, &["rev-parse", "HEAD"])?;
    // Merge commits keep the default branch as first parent, so commits that came in
    // through a merge are reachable but not on this chain.
    let mainline = git(root, &["rev-list", "--first-parent", &base])?;
    // A branch started from someone else's merged commit looks the same, so also ask the
    // reflog whether anything was committed on this branch.
    let log = git(
        root,
        &[
            "reflog",
            "show",
            "--format=%gs",
            &format!("refs/heads/{branch}"),
        ],
    )?;
    let committed_here = log.lines().any(|l| l.starts_with("commit"));
    Some(if committed_here && !mainline.lines().any(|c| c == head) {
        MergeState::Merged
    } else {
        MergeState::NoOwnCommits
    })
}

/// True only when the checkout containing `dir` is positively known to be merged.
pub fn is_merged(dir: &Path) -> bool {
    checkout_root(dir).is_some_and(|r| inspect(&r).state == MergeState::Merged)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn run(dir: &Path, args: &[&str]) {
        let ok = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
            .args([
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.hooksPath=/dev/null",
            ])
            .args(args)
            .status()
            .unwrap()
            .success();
        assert!(ok, "git {args:?}");
    }

    /// A Rust checkout on branch `topic` with one commit of its own and a `target`.
    pub(crate) fn repo(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ds-git-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("target/debug")).unwrap();
        std::fs::write(d.join("Cargo.toml"), "").unwrap();
        std::fs::write(d.join(".gitignore"), "target\n").unwrap();
        run(&d, &["init", "-q", "-b", "main"]);
        run(&d, &["add", "."]);
        run(&d, &["commit", "-qm", "init"]);
        run(&d, &["update-ref", "refs/remotes/origin/main", "main"]);
        run(&d, &["checkout", "-qb", "topic"]);
        run(&d, &["commit", "-q", "--allow-empty", "-m", "work"]);
        d
    }

    pub(crate) fn merge_topic(d: &Path) {
        run(d, &["checkout", "-q", "main"]);
        run(d, &["merge", "-q", "--no-ff", "-m", "merge", "topic"]);
        run(d, &["update-ref", "refs/remotes/origin/main", "main"]);
        run(d, &["checkout", "-q", "topic"]);
    }

    #[test]
    fn tells_merged_work_from_unfinished_and_fresh_branches() {
        let d = repo("states");
        let state = || inspect(&d).state;
        assert_eq!(state(), MergeState::Unmerged);

        merge_topic(&d);
        assert_eq!(state(), MergeState::Merged);
        assert!(is_merged(&d.join("target")));
        assert_eq!(inspect(&d).branch.as_deref(), Some("topic"));
        assert_eq!(inspect(&d).base.as_deref(), Some("origin/main"));

        run(&d, &["config", "status.showUntrackedFiles", "no"]);
        std::fs::write(d.join("new.rs"), "").unwrap();
        assert_eq!(state(), MergeState::Dirty);
        std::fs::remove_file(d.join("new.rs")).unwrap();

        run(&d, &["checkout", "-qb", "fresh", "origin/main"]);
        assert_eq!(state(), MergeState::NoOwnCommits);

        // Follow-up work started from a commit that has since been merged.
        run(&d, &["checkout", "-qb", "child", "topic"]);
        assert_eq!(state(), MergeState::NoOwnCommits);

        run(&d, &["checkout", "-q", "--detach", "topic"]);
        assert_eq!(state(), MergeState::Detached);

        run(&d, &["checkout", "-q", "topic"]);
        run(&d, &["branch", "-m", "develop"]);
        assert_eq!(state(), MergeState::LongLived);
        run(&d, &["branch", "-m", "topic"]);

        std::fs::write(d.join(".gitmodules"), "").unwrap();
        assert_eq!(state(), MergeState::Unknown);
        std::fs::remove_file(d.join(".gitmodules")).unwrap();

        run(&d, &["update-ref", "-d", "refs/remotes/origin/main"]);
        assert_eq!(state(), MergeState::Unknown);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn does_not_run_filters_from_the_repository() {
        let d = repo("filter");
        std::fs::write(d.join(".gitattributes"), "f filter=a.b=c\n").unwrap();
        std::fs::write(d.join("f"), "one").unwrap();
        run(&d, &["add", "."]);
        run(&d, &["commit", "-qm", "f"]);
        let mark = d.join("target/ran");
        let clean = format!("touch '{}'; cat", mark.display());
        run(&d, &["config", "filter.a.b=c.clean", &clean]);
        // Same size, new mtime: git has to read the file again.
        let touch = || std::fs::write(d.join("f"), "one").unwrap();

        std::thread::sleep(std::time::Duration::from_millis(1100));
        touch();
        assert_eq!(inspect(&d).state, MergeState::Unmerged);
        assert!(!mark.exists());

        // The setup is real: a plain status does run the filter.
        run(&d, &["status", "--porcelain"]);
        assert!(mark.exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn checkout_root_follows_symlinks() {
        let d = repo("link");
        let link = d.with_extension("link");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(d.join("target"), &link).unwrap();
        assert_eq!(checkout_root(&link), d.canonicalize().ok());
        std::fs::remove_file(&link).unwrap();
        std::fs::remove_dir_all(&d).unwrap();
    }
}
