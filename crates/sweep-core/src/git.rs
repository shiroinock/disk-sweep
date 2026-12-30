//! Whether the work in a git checkout has already landed on the default branch.
//! Read-only and offline: it only looks at refs that were fetched earlier.

use crate::platform::find_program;
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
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
    /// Only files with a content filter such as Git LFS look changed. Filters are not run
    /// here, so it is unclear whether they really are.
    FiltersNotRun,
    /// git is missing or older than 2.31, refused to run, `origin/HEAD` does not say which
    /// branch is the default, submodules are involved, git was told to ignore changes to
    /// some files or to look at another directory, or the checkout does not track the project.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitInfo {
    pub state: MergeState,
    /// `None` when HEAD is detached.
    pub branch: Option<String>,
    /// The ref HEAD was compared with, e.g. `origin/main`.
    pub base: Option<String>,
    /// What HEAD points at.
    #[serde(default)]
    pub commit: Option<String>,
    /// Here and below, `None` means that git could not tell.
    #[serde(default)]
    pub has_remote: Option<bool>,
    /// Uncommitted or untracked files.
    #[serde(default)]
    pub uncommitted: Option<bool>,
    /// HEAD has commits that no remote-tracking branch contains.
    #[serde(default)]
    pub unpushed: Option<bool>,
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
fn git_bytes(dir: &Path, config: &[(String, &str)], args: &[&str]) -> Option<Vec<u8>> {
    let mut cmd = Command::new(find_program("git", &[])?);
    cmd.arg("-C")
        .arg(dir)
        .args(["-c", "core.fsmonitor=false"])
        // Would run `gpg.program`.
        .args(["-c", "log.showSignature=false"])
        .args(args)
        // Keep `status` from rewriting the index, whose mtime feeds `idle_days`.
        .env("GIT_OPTIONAL_LOCKS", "0")
        // Stay offline in partial clones.
        .env("GIT_NO_LAZY_FETCH", "1")
        // The same for versions of git that do not know the variable above.
        .env("GIT_ALLOW_PROTOCOL", "")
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
    out.status.success().then_some(out.stdout)
}

/// Output that is not UTF-8 counts as a failure: a mangled filter name would not be turned off.
fn git_with(dir: &Path, config: &[(String, &str)], args: &[&str]) -> Option<String> {
    let out = String::from_utf8(git_bytes(dir, config, args)?).ok()?;
    Some(out.trim_end().to_string())
}

fn git(dir: &Path, args: &[&str]) -> Option<String> {
    git_with(dir, &[], args)
}

/// Whether git reads `GIT_CONFIG_COUNT` (2.31). Older versions ignore it without a word,
/// and would run the filters.
fn reads_config_from_env(version: &str) -> bool {
    let mut parts = version
        .trim_start_matches("git version ")
        .split(|c: char| !c.is_ascii_digit())
        .map(|p| p.parse::<u32>().unwrap_or(0));
    (parts.next().unwrap_or(0), parts.next().unwrap_or(0)) >= (2, 31)
}

/// Settings that turn off every configured content filter, which `status` would run.
fn without_filters(root: &Path) -> Option<Vec<(String, &'static str)>> {
    if !reads_config_from_env(&git(root, &["version"])?) {
        return None;
    }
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

/// Name of the ref that `name` points to, without `prefix`. `--short` would add `heads/`
/// when a tag has the same name.
fn points_to(root: &Path, name: &str, prefix: &str) -> Option<String> {
    let full = git(root, &["symbolic-ref", "-q", name])?;
    full.strip_prefix(prefix).map(str::to_string)
}

/// Only what `origin/HEAD` says: a branch called `main` need not be the default one.
fn default_branch(root: &Path) -> Option<String> {
    points_to(root, "refs/remotes/origin/HEAD", "refs/remotes/").filter(|r| {
        let full = format!("refs/remotes/{r}");
        git(root, &["rev-parse", "-q", "--verify", &full]).is_some()
    })
}

/// Whether `status` may stay silent about edits, because files are marked `assume-unchanged`
/// or `skip-worktree`. Sparse checkouts mark the files they leave out; those do not exist.
fn hides_changes(root: &Path) -> Option<bool> {
    let files = git_bytes(root, &[], &["ls-files", "-v", "-z"])?;
    Some(files.split(|b| *b == 0).any(|entry| {
        match entry {
            [tag, b' ', path @ ..] => {
                tag.is_ascii_lowercase()
                    || *tag == b'S'
                        && root
                            .join(OsStr::from_bytes(path))
                            .symlink_metadata()
                            .is_ok()
            }
            _ => false,
        }
    }))
}

pub fn inspect(root: &Path) -> GitInfo {
    let base = default_branch(root);
    let branch = points_to(root, "HEAD", "refs/heads/");
    let own_tree = reads_own_tree(root).unwrap_or(false);
    let tree = if own_tree {
        tree_state(root).unwrap_or(Tree::Unknown)
    } else {
        Tree::Unknown
    };
    let state = match (&base, &branch) {
        (None, _) => MergeState::Unknown,
        (_, None) => MergeState::Detached,
        _ if !own_tree => MergeState::Unknown,
        (Some(base), Some(branch)) if is_long_lived(branch, base) => MergeState::LongLived,
        (Some(base), Some(branch)) => match tree {
            Tree::Clean => merge_state(root, base, branch).unwrap_or(MergeState::Unknown),
            Tree::Dirty => MergeState::Dirty,
            Tree::FiltersNotRun => MergeState::FiltersNotRun,
            Tree::Unknown => MergeState::Unknown,
        },
    };
    let unpushed = git(
        root,
        &["rev-list", "--count", "HEAD", "--not", "--remotes", "--"],
    );
    GitInfo {
        state,
        branch,
        base,
        commit: git(root, &["rev-parse", "-q", "--verify", "HEAD"]),
        has_remote: has_remote(root),
        uncommitted: match tree {
            Tree::Clean => Some(false),
            Tree::Dirty => Some(true),
            Tree::FiltersNotRun | Tree::Unknown => None,
        },
        unpushed: unpushed.map(|n| n != "0"),
    }
}

pub fn has_remote(dir: &Path) -> Option<bool> {
    git(dir, &["remote"]).map(|r| !r.is_empty())
}

/// URL of `origin`, or of the only remote. May contain credentials: do not print it.
pub fn remote_url(root: &Path) -> Option<String> {
    let remotes = git(root, &["remote"])?;
    let names: Vec<&str> = remotes.lines().collect();
    let name = match names[..] {
        [only] => only,
        _ => names.into_iter().find(|n| *n == "origin")?,
    };
    git(root, &["remote", "get-url", "--", name])
}

pub(crate) fn is_long_lived(branch: &str, base: &str) -> bool {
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

#[derive(Clone, Copy)]
enum Tree {
    Clean,
    Dirty,
    FiltersNotRun,
    Unknown,
}

/// Whether what git says is about the files in `root`, and all of them.
fn reads_own_tree(root: &Path) -> Option<bool> {
    // `core.worktree` can make git look at another directory than this one.
    let top = git(root, &["rev-parse", "--show-toplevel"])?;
    if Path::new(&top).canonicalize().ok()? != root.canonicalize().ok()? {
        return Some(false);
    }
    // `status` would run git inside submodules with their own config, and a submodule's
    // state says nothing about the project that contains it.
    let superproject = git(root, &["rev-parse", "--show-superproject-working-tree"])?;
    Some(!root.join(".gitmodules").exists() && superproject.is_empty())
}

fn tree_state(root: &Path) -> Option<Tree> {
    // Set the mode here: `status.showUntrackedFiles=no` would hide unfinished work.
    let status = [
        "status",
        "--porcelain",
        "-z",
        "--untracked-files=normal",
        "--ignore-submodules=dirty",
    ];
    let changes = git_with(root, &without_filters(root)?, &status)?;
    if !changes.is_empty() {
        return Some(if only_filtered_files(root, &changes) {
            Tree::FiltersNotRun
        } else {
            Tree::Dirty
        });
    }
    Some(if hides_changes(root)? {
        Tree::Unknown
    } else {
        Tree::Clean
    })
}

/// For a clean checkout.
fn merge_state(root: &Path, base: &str, branch: &str) -> Option<MergeState> {
    let base = format!("refs/remotes/{base}");
    let ahead = git(root, &["rev-list", "--count", &format!("{base}..HEAD")])?;
    if ahead != "0" {
        return Some(MergeState::Unmerged);
    }
    let head = git(root, &["rev-parse", "HEAD"])?;
    // Merge commits keep the default branch as first parent, so commits that came in
    // through a merge are reachable but not on this chain.
    let log = git_bytes(
        root,
        &[],
        &["log", "--first-parent", "--format=%H %P%x09%s", &base],
    )?;
    // Old commit messages may be in any encoding.
    let log = String::from_utf8_lossy(&log);
    let mainline: Vec<(&str, &str)> = log.lines().filter_map(|l| l.split_once('\t')).collect();
    if mainline.iter().any(|(ids, _)| ids.starts_with(&head)) {
        return Some(MergeState::NoOwnCommits);
    }
    // A branch started from someone else's merged commit looks the same up to here. Ask
    // for a sign of this branch itself: a merge that names it, or a commit in its reflog
    // (which git drops after 90 days by default).
    let merged_by_name = mainline.iter().any(|(ids, subject)| {
        ids.split(' ').skip(2).any(|parent| parent == head) && names_branch(subject, branch)
    });
    let committed_here = || {
        let log = git(
            root,
            &[
                "reflog",
                "show",
                "--format=%H %gs",
                &format!("refs/heads/{branch}"),
            ],
        );
        // Entries for HEAD itself: a commit that was reset away says nothing about it.
        // `git branch -c` copies the older entries of another branch.
        log.is_some_and(|l| {
            l.lines()
                .filter_map(|l| l.split_once(' '))
                .take_while(|(_, entry)| !entry.starts_with("Branch: copied "))
                .any(|(id, entry)| id == head && creates_commit(entry, &head))
        })
    };
    Some(if merged_by_name || committed_here() {
        MergeState::Merged
    } else {
        MergeState::NoOwnCommits
    })
}

/// Whether every change is an unstaged edit of a file with a content filter such as Git LFS.
/// With filters off, git cannot tell those from unchanged files.
fn only_filtered_files(root: &Path, changes: &str) -> bool {
    let paths: Option<Vec<&str>> = changes
        .split_terminator('\0')
        .map(|c| c.strip_prefix(" M "))
        .collect();
    let Some(paths) = paths.filter(|p| p.len() <= 1000) else {
        return false;
    };
    let mut args = vec!["check-attr", "-z", "filter", "--"];
    args.extend(&paths);
    // Path, attribute name and value for each path.
    git(root, &args).is_some_and(|out| {
        let fields: Vec<&str> = out.split_terminator('\0').collect();
        fields.len() == paths.len() * 3
            && fields
                .chunks(3)
                .all(|f| !["unspecified", "unset", "set"].contains(&f[2]))
    })
}

/// Whether a reflog entry that moved a branch to `head` made that commit, rather than
/// moving to one that existed.
fn creates_commit(entry: &str, head: &str) -> bool {
    if let Some((_, onto)) = entry.split_once(" (finish): ") {
        // `rebase` and `pull --rebase`; without commits to replay it ends up on the new base.
        return !onto.ends_with(&format!(" onto {head}"));
    }
    ["commit", "cherry-pick", "revert", "am"].iter().any(|c| {
        entry
            .strip_prefix(c)
            .is_some_and(|rest| rest.starts_with([':', ' ']))
    }) && entry != "cherry-pick: fast-forward"
}

/// `Merge pull request #1 from owner/<branch>` or `Merge branch '<branch>' ...`.
fn names_branch(subject: &str, branch: &str) -> bool {
    subject
        .strip_prefix("Merge pull request #")
        .and_then(|s| s.split_once(" from "))
        .and_then(|(_, from)| from.split_once('/'))
        .is_some_and(|(_, b)| b == branch)
        || subject.starts_with(&format!("Merge branch '{branch}'"))
}

/// Whether `project` holds files tracked by the checkout around it. An ignored folder can
/// hold a project of its own, about which the checkout says nothing.
pub fn is_tracked(project: &Path) -> bool {
    git_bytes(project, &[], &["ls-files", "--", "."]).is_some_and(|o| !o.is_empty())
}

/// True only when `project` is positively known to be part of a merged checkout.
pub fn is_merged(project: &Path) -> bool {
    checkout_root(project).is_some_and(|r| inspect(&r).state == MergeState::Merged)
        && is_tracked(project)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn run(dir: &Path, args: &[&str]) {
        let ok = Command::new("git")
            .arg("--no-pager")
            .arg("-C")
            .arg(dir)
            // Set when the tests run from a git hook; they would point at the real repository.
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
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
        run(
            &d,
            &[
                "symbolic-ref",
                "refs/remotes/origin/HEAD",
                "refs/remotes/origin/main",
            ],
        );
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
        assert!(is_merged(&d));
        // An untracked project in an ignored folder.
        assert!(!is_merged(&d.join("target")));
        assert_eq!(inspect(&d).branch.as_deref(), Some("topic"));
        assert_eq!(inspect(&d).base.as_deref(), Some("origin/main"));

        // A tag with the same name makes the short name ambiguous.
        run(&d, &["tag", "topic", "main"]);
        assert_eq!(state(), MergeState::Merged);
        run(&d, &["tag", "-d", "topic"]);

        run(&d, &["config", "status.showUntrackedFiles", "no"]);
        std::fs::write(d.join("new.rs"), "").unwrap();
        assert_eq!(state(), MergeState::Dirty);
        std::fs::remove_file(d.join("new.rs")).unwrap();

        run(&d, &["checkout", "-qb", "fresh", "origin/main"]);
        assert_eq!(state(), MergeState::NoOwnCommits);

        // Follow-up work started from a commit that has since been merged.
        run(&d, &["checkout", "-qb", "child", "topic"]);
        assert_eq!(state(), MergeState::NoOwnCommits);

        run(&d, &["branch", "-c", "topic", "copy"]);
        run(&d, &["checkout", "-q", "copy"]);
        assert_eq!(state(), MergeState::NoOwnCommits);
        run(&d, &["checkout", "-q", "child"]);

        // A commit that was thrown away is not finished work.
        run(&d, &["commit", "-q", "--allow-empty", "-m", "tmp"]);
        run(&d, &["reset", "-q", "--hard", "HEAD~1"]);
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
    fn does_not_guess_the_default_branch() {
        let d = repo("no-origin-head");
        merge_topic(&d);
        run(&d, &["symbolic-ref", "-d", "refs/remotes/origin/HEAD"]);
        assert_eq!(inspect(&d).state, MergeState::Unknown);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn config_that_points_git_elsewhere_is_not_trusted() {
        let d = repo("elsewhere");
        merge_topic(&d);
        let other = d.join("target/copy");
        std::fs::create_dir_all(&other).unwrap();
        for f in ["Cargo.toml", ".gitignore"] {
            std::fs::copy(d.join(f), other.join(f)).unwrap();
        }
        run(&d, &["config", "core.worktree", other.to_str().unwrap()]);
        std::fs::write(d.join("new.rs"), "").unwrap();
        assert_eq!(inspect(&d).state, MergeState::Unknown);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn files_with_hidden_changes_are_not_trusted() {
        let d = repo("hidden");
        merge_topic(&d);
        for (on, off) in [
            ("--assume-unchanged", "--no-assume-unchanged"),
            ("--skip-worktree", "--no-skip-worktree"),
        ] {
            run(&d, &["update-index", on, "Cargo.toml"]);
            std::fs::write(d.join("Cargo.toml"), "# local").unwrap();
            assert_eq!(inspect(&d).state, MergeState::Unknown, "{on}");
            std::fs::write(d.join("Cargo.toml"), "").unwrap();
            run(&d, &["update-index", off, "Cargo.toml"]);
            assert_eq!(inspect(&d).state, MergeState::Merged, "{off}");
        }
        // Left out by a sparse checkout.
        run(&d, &["update-index", "--skip-worktree", "Cargo.toml"]);
        std::fs::remove_file(d.join("Cargo.toml")).unwrap();
        assert_eq!(inspect(&d).state, MergeState::Merged);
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
    fn merge_commit_naming_the_branch_replaces_an_expired_reflog() {
        let d = repo("expired");
        run(&d, &["checkout", "-q", "main"]);
        let subject = "Merge pull request #1 from someone/topic";
        run(&d, &["merge", "-q", "--no-ff", "-m", subject, "topic"]);
        run(&d, &["update-ref", "refs/remotes/origin/main", "main"]);
        run(&d, &["checkout", "-q", "topic"]);
        run(&d, &["reflog", "expire", "--expire=all", "--all"]);
        assert_eq!(inspect(&d).state, MergeState::Merged);
        run(&d, &["checkout", "-qb", "child"]);
        assert_eq!(inspect(&d).state, MergeState::NoOwnCommits);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn needs_git_that_reads_config_from_the_environment() {
        assert!(reads_config_from_env("git version 2.50.1 (Apple Git-155)"));
        assert!(reads_config_from_env("git version 2.31.0"));
        assert!(reads_config_from_env("git version 3.0.0-rc1"));
        assert!(!reads_config_from_env("git version 2.30.2"));
        assert!(!reads_config_from_env("unexpected"));
    }

    #[test]
    fn rebased_work_counts_but_an_empty_rebase_does_not() {
        let d = repo("rebase");
        run(&d, &["checkout", "-q", "main"]);
        run(&d, &["commit", "-q", "--allow-empty", "-m", "other"]);
        run(&d, &["checkout", "-q", "topic"]);
        std::fs::write(d.join("work.rs"), "").unwrap();
        run(&d, &["add", "."]);
        run(&d, &["commit", "-qm", "real work"]);
        run(&d, &["rebase", "-q", "main"]);
        merge_topic(&d);
        assert_eq!(inspect(&d).state, MergeState::Merged);

        run(&d, &["checkout", "-qb", "empty", "topic~1"]);
        run(&d, &["rebase", "-q", "topic"]);
        assert_eq!(inspect(&d).state, MergeState::NoOwnCommits);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn matches_whole_branch_names() {
        assert!(names_branch("Merge pull request #1 from o/a/b", "a/b"));
        assert!(!names_branch("Merge pull request #1 from o/a/b", "b"));
        assert!(names_branch("Merge branch 'b' into main", "b"));
        assert!(!names_branch("Merge branch 'bc'", "b"));
    }

    #[test]
    fn does_not_run_gpg_program_from_the_repository() {
        use std::os::unix::fs::PermissionsExt;
        let d = repo("gpg");
        merge_topic(&d);
        // A signed commit on top of topic, merged as well. The signature need not be valid.
        let raw = Command::new("git")
            .arg("-C")
            .arg(&d)
            .env_remove("GIT_DIR")
            .args(["cat-file", "commit", "topic"])
            .output()
            .unwrap();
        let raw = String::from_utf8(raw.stdout).unwrap();
        let sig = "gpgsig -----BEGIN PGP SIGNATURE-----\n \n x\n -----END PGP SIGNATURE-----";
        let object = d.join("target/commit");
        std::fs::write(&object, raw.replacen("\n\n", &format!("\n{sig}\n\n"), 1)).unwrap();
        let oid = git(
            &d,
            &[
                "hash-object",
                "-t",
                "commit",
                "-w",
                object.to_str().unwrap(),
            ],
        )
        .unwrap();
        run(&d, &["reset", "-q", "--hard", &oid]);
        merge_topic(&d);

        let mark = d.join("target/ran");
        let gpg = d.join("target/gpg");
        std::fs::write(&gpg, format!("#!/bin/sh\ntouch '{}'\n", mark.display())).unwrap();
        std::fs::set_permissions(&gpg, PermissionsExt::from_mode(0o755)).unwrap();
        run(&d, &["config", "gpg.program", gpg.to_str().unwrap()]);
        run(&d, &["config", "log.showSignature", "true"]);
        // Reads both the log and the reflog; the commit was not made on this branch.
        assert_eq!(inspect(&d).state, MergeState::NoOwnCommits);
        assert!(!mark.exists());

        // The setup is real: a plain log does run it.
        run(&d, &["log", "-1", "--format=%H", "topic"]);
        assert!(mark.exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn filter_names_that_are_not_utf8_are_not_trusted() {
        use std::io::Write;
        let d = repo("bytes");
        merge_topic(&d);
        assert_eq!(inspect(&d).state, MergeState::Merged);
        std::fs::OpenOptions::new()
            .append(true)
            .open(d.join(".git/config"))
            .unwrap()
            .write_all(b"[filter \"a\xff\"]\n\tclean = false\n")
            .unwrap();
        assert_eq!(inspect(&d).state, MergeState::Unknown);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn filtered_files_are_not_called_dirty() {
        let d = repo("lfs");
        run(&d, &["config", "filter.up.clean", "tr a-z A-Z"]);
        std::fs::write(d.join(".gitattributes"), "*.bin filter=up\n").unwrap();
        std::fs::write(d.join("a.bin"), "one").unwrap();
        std::fs::write(d.join("b.txt"), "one").unwrap();
        run(&d, &["add", "."]);
        run(&d, &["commit", "-qm", "files"]);
        std::thread::sleep(std::time::Duration::from_millis(1100));
        std::fs::write(d.join("a.bin"), "one").unwrap();
        assert_eq!(inspect(&d).state, MergeState::FiltersNotRun);
        std::fs::write(d.join("b.txt"), "two").unwrap();
        assert_eq!(inspect(&d).state, MergeState::Dirty);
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
