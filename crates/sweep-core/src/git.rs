//! Whether the work in a git checkout has already landed on the default branch.
//! Read-only and offline: it only looks at refs that were fetched earlier.

use crate::guard::{is_below, Guard};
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

/// Whether `dir` is the top of a checkout. A link into a protected location counts: git would
/// follow it. The name alone does not: `/Users/.git` is off limits by its name on every Mac, and
/// all checkouts are below it.
pub(crate) fn has_dot_git(guard: &Guard, dir: &Path) -> bool {
    let dot_git = dir.join(".git");
    let is_there = || std::fs::symlink_metadata(&dot_git).is_ok();
    guard.exists(&dot_git)
        || guard.try_enter(&dot_git).is_err() && (guard.try_enter(dir).is_err() || is_there())
}

/// The checkout containing `dir`. `.git` is a file in linked worktrees.
pub fn checkout_root(guard: &Guard, dir: &Path) -> Option<PathBuf> {
    // Relative roots and symlinks hide the real parents.
    guard
        .canonicalize(dir)
        .ok()?
        .ancestors()
        .find(|d| has_dot_git(guard, d))
        .map(Path::to_path_buf)
}

/// Whether `project` is in a checkout that git is not asked about, because it could open a
/// protected location. Nothing tells then whether there is unfinished work.
pub(crate) fn is_out_of_reach(guard: &Guard, project: &Path) -> bool {
    guard.active() && checkout_root(guard, project).is_some() && !may_run(guard, project)
}

/// Whether git, which knows nothing of the guard, would keep out of protected locations when
/// started in `dir`. It reads the repository wherever that is, and follows its settings. Every
/// public function that runs git in a new place asks this first.
///
/// This does not walk the checkout, so it misses a protected location with an unusual place,
/// such as a photo library between the sources: `git status` lists untracked folders.
fn may_run(guard: &Guard, dir: &Path) -> bool {
    if !guard.active() {
        return true;
    }
    if guard.enter(dir).is_err() {
        return false;
    }
    let root = checkout_root(guard, dir);
    // Without a checkout only the settings of the user count. Keep those under an empty path.
    let key = root.clone().unwrap_or_default();
    if root.is_none() && in_bare_repository(guard, dir) {
        return false;
    }
    if let Some(known) = guard.git.lock().unwrap().get(&key) {
        return *known;
    }
    let ok = match &root {
        Some(root) => {
            !guard.has_places_below(root)
                && repository_is_open(guard, root, root.join(".git"))
                && repositories_above_are_open(guard, root)
        }
        None => user_config_is_open(&Settings {
            guard,
            root: Path::new("/"),
            git_dirs: vec![],
        }),
    };
    guard.git.lock().unwrap().insert(key, ok);
    ok
}

/// git also finds repositories that have no checkout. They are of no use here.
fn in_bare_repository(guard: &Guard, dir: &Path) -> bool {
    guard
        .canonicalize(dir)
        .is_ok_and(|real| real.ancestors().any(looks_like_repository))
}

fn looks_like_repository(dir: &Path) -> bool {
    ["HEAD", "objects", "refs"]
        .iter()
        .all(|f| std::fs::symlink_metadata(dir.join(f)).is_ok())
}

/// `rev-parse --show-superproject-working-tree` starts git above `root`, where that opens the
/// next repository it finds. It only lists the index there, so folders below do not matter.
fn repositories_above_are_open(guard: &Guard, root: &Path) -> bool {
    for dir in root.ancestors().skip(1) {
        let dot_git = dir.join(".git");
        if has_dot_git(guard, dir) {
            if !repository_is_open(guard, dir, dot_git.clone()) {
                return false;
            }
            // git goes on above a folder that only has the name, but not above such a file.
            if !dot_git.is_dir() || looks_like_repository(&dot_git) {
                return true;
            }
        }
        if looks_like_repository(dir) {
            return repository_is_open(guard, dir, dir.to_path_buf());
        }
    }
    true
}

/// Whether the repository of the checkout, what it borrows from, and the settings that apply
/// to it can be read. `dot_git`: its directory, or the file that says where that is.
fn repository_is_open(guard: &Guard, root: &Path, dot_git: PathBuf) -> bool {
    let points_to = |file: &Path, prefix: &str| {
        let text = guard.read_to_string(file).ok()?;
        let to = text.strip_prefix(prefix)?.trim_end().to_string();
        Some(file.parent()?.join(to))
    };
    if guard.enter(&dot_git).is_err() {
        return false;
    }
    let git_dir = points_to(&dot_git, "gitdir: ").unwrap_or(dot_git);
    let Ok(real_git_dir) = guard.enter(&git_dir).map(|_| guard.canonicalize(&git_dir)) else {
        return false;
    };
    let common = points_to(&git_dir.join("commondir"), "").unwrap_or_else(|| git_dir.clone());
    let parts = ["refs", "logs", "info", "packed-refs", "worktrees"];
    let own = ["HEAD", "index", "commondir"];
    let mut stores = vec![common.join("objects")];
    let mut seen = 0;
    while let Some(store) = stores.pop() {
        let list = store.join("info/alternates");
        seen += 1;
        if seen > 20
            || [&store, &store.join("pack"), &list]
                .iter()
                .any(|p| guard.enter(p).is_err())
        {
            return false;
        }
        let text = guard.read(&list).unwrap_or_default();
        for line in text.split(|b| *b == b'\n') {
            match line {
                [] | [b'#', ..] => {}
                // Quoted, with escapes.
                [b'"', ..] => return false,
                _ => stores.push(store.join(OsStr::from_bytes(line))),
            }
        }
    }
    let settings = Settings {
        guard,
        root,
        git_dirs: std::iter::once(git_dir.clone())
            .chain(real_git_dir.ok())
            .collect(),
    };
    parts.iter().all(|p| guard.enter(&common.join(p)).is_ok())
        && own.iter().all(|p| guard.enter(&git_dir.join(p)).is_ok())
        && user_config_is_open(&settings)
        && settings.are_open(&common.join("config"), 0)
        && settings.are_open(&git_dir.join("config.worktree"), 0)
}

/// Whether the settings that apply everywhere can be read, wherever the environment says they
/// are. [`git_bytes`] passes on the variables that are looked at here, and none of the others
/// that lead to other files. A system file elsewhere, such as Homebrew's, is not known here.
fn user_config_is_open(settings: &Settings) -> bool {
    let guard = settings.guard;
    let var = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty());
    // Settings given to a git that started this can name any file. Without the objects that are
    // elsewhere git fails, and would not show unfinished work. So neither passed on nor ignored.
    let unclear = [
        "GIT_CONFIG_PARAMETERS",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    ];
    if unclear.iter().any(|v| var(v).is_some()) {
        return false;
    }
    let home = guard.home();
    let xdg = var("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".config"));
    let mut files = match std::env::var_os("GIT_CONFIG_GLOBAL") {
        Some(file) => vec![PathBuf::from(file)],
        None => vec![home.join(".gitconfig"), xdg.join("git/config")],
    };
    // Any other value may mean that git does read it.
    if !var("GIT_CONFIG_NOSYSTEM").is_some_and(|v| v == "1" || v == "true") {
        files.push(var("GIT_CONFIG_SYSTEM").map_or("/etc/gitconfig".into(), PathBuf::from));
    }
    files.retain(|f| !f.as_os_str().is_empty());
    // git would look for a relative one from where it runs.
    files
        .iter()
        .all(|f| f.is_absolute() && settings.are_open(f, 0))
        && ["git/ignore", "git/attributes"]
            .iter()
            .all(|f| guard.enter(&xdg.join(f)).is_ok())
}

/// Judges config files by what they make git open in one checkout.
struct Settings<'a> {
    guard: &'a Guard,
    /// Where git runs.
    root: &'a Path,
    /// The directory of the repository, as it is written and as it is.
    git_dirs: Vec<PathBuf>,
}

impl Settings<'_> {
    /// Whether a config file, and the files and folders it names, are outside protected
    /// locations. What is unclear counts as inside.
    fn are_open(&self, file: &Path, depth: usize) -> bool {
        if depth > 5 || self.guard.enter(file).is_err() {
            return false;
        }
        let Ok(bytes) = self.guard.read(file) else {
            return true;
        };
        let Some(entries) = config_entries(&String::from_utf8_lossy(&bytes)) else {
            return false;
        };
        let dir = file.parent().unwrap_or(file);
        entries.iter().all(|e| {
            let base = match (e.section.as_str(), e.key.as_str()) {
                ("include", "path") | ("core", "worktree") => dir,
                ("includeif", "path") => {
                    if self.is_for_elsewhere(&e.subsection) {
                        return true;
                    }
                    dir
                }
                ("core", "excludesfile" | "attributesfile")
                | ("mailmap", "file")
                | ("trace2", "normaltarget" | "perftarget" | "eventtarget") => self.root,
                _ => return true,
            };
            if e.value.is_empty() {
                return true;
            }
            let path = match e.value.strip_prefix("~/") {
                Some(rest) => self.guard.home().join(rest),
                // Homes of others, `%(prefix)`, `:(optional)`.
                None if e.value.starts_with(['~', '%', ':']) => return false,
                None => base.join(&e.value),
            };
            self.guard.enter(&path).is_ok()
                && (!e.section.starts_with("include") || self.are_open(&path, depth + 1))
        })
    }

    /// Whether the condition of an `includeIf` certainly does not hold here. Only for a plain
    /// folder in `gitdir:`; anything else might hold.
    fn is_for_elsewhere(&self, condition: &str) -> bool {
        let pattern = condition
            .strip_prefix("gitdir:")
            .or_else(|| condition.strip_prefix("gitdir/i:"));
        let Some(pattern) = pattern else {
            return false;
        };
        let folder = pattern.strip_suffix("**").unwrap_or(pattern);
        if !folder.is_ascii()
            || folder.contains(['*', '?', '[', '\\'])
            || folder.split('/').any(|p| p == "..")
        {
            return false;
        }
        let holds = |dir: &PathBuf| match folder.strip_prefix("~/") {
            Some(rest) => self.guard.is_in_home(dir, Path::new(rest)),
            None => is_below(dir, Path::new(folder)),
        };
        (folder.starts_with('/') || folder.starts_with("~/")) && !self.git_dirs.iter().any(holds)
    }
}

/// One setting. Section and key are in lower case.
#[derive(Debug, PartialEq, Eq)]
struct ConfigEntry {
    section: String,
    subsection: String,
    key: String,
    value: String,
}

/// The settings in a git config file; `None` if it is not valid.
fn config_entries(text: &str) -> Option<Vec<ConfigEntry>> {
    let text = text.replace("\r\n", "\n");
    let mut chars = text.trim_start_matches('\u{feff}').chars().peekable();
    let mut out = Vec::new();
    let (mut section, mut subsection) = (String::new(), String::new());
    while let Some(c) = chars.next() {
        match c {
            c if c.is_whitespace() => {}
            '#' | ';' => {
                chars.by_ref().find(|c| *c == '\n');
            }
            '[' => {
                (section, subsection) = (String::new(), String::new());
                loop {
                    match chars.next()? {
                        ']' => break,
                        '\n' => return None,
                        '"' => loop {
                            match chars.next()? {
                                '"' => break,
                                '\n' => return None,
                                '\\' => subsection.push(chars.next()?),
                                c => subsection.push(c),
                            }
                        },
                        c if c.is_whitespace() => {}
                        c => section.push(c.to_ascii_lowercase()),
                    }
                }
            }
            c if c.is_ascii_alphabetic() => {
                let mut key = c.to_ascii_lowercase().to_string();
                while let Some(c) = chars.next_if(|c| c.is_ascii_alphanumeric() || *c == '-') {
                    key.push(c.to_ascii_lowercase());
                }
                while chars.next_if(|c| *c == ' ' || *c == '\t').is_some() {}
                let value = match chars.next() {
                    Some('=') => config_value(&mut chars)?,
                    Some('\n') | None => String::new(),
                    Some('#' | ';') => {
                        chars.by_ref().find(|c| *c == '\n');
                        String::new()
                    }
                    Some(_) => return None,
                };
                out.push(ConfigEntry {
                    section: section.clone(),
                    subsection: subsection.clone(),
                    key,
                    value,
                });
            }
            _ => return None,
        }
    }
    Some(out)
}

/// The rest of a setting after `=`, up to the end of the line.
fn config_value(chars: &mut std::iter::Peekable<std::str::Chars>) -> Option<String> {
    let mut value = String::new();
    // What is longer than this are spaces at the end.
    let mut kept = 0;
    let (mut quoted, mut comment) = (false, false);
    loop {
        match chars.next() {
            None | Some('\n') if quoted => return None,
            None | Some('\n') => break,
            Some(_) if comment => {}
            Some('#' | ';') if !quoted => comment = true,
            Some('"') => {
                quoted = !quoted;
                kept = value.len();
            }
            Some('\\') => {
                match chars.next()? {
                    // Goes on in the next line.
                    '\n' => continue,
                    'n' => value.push('\n'),
                    't' => value.push('\t'),
                    'b' => value.push('\u{8}'),
                    c @ ('"' | '\\') => value.push(c),
                    _ => return None,
                }
                kept = value.len();
            }
            Some(c) if quoted || !c.is_whitespace() => {
                value.push(c);
                kept = value.len();
            }
            Some(c) if !value.is_empty() => value.push(c),
            Some(_) => {}
        }
    }
    value.truncate(kept);
    Some(value)
}

/// Variables that make git open other files than [`may_run`] looked at, or write some. The
/// values of `GIT_CONFIG_GLOBAL` and `GIT_CONFIG_SYSTEM` were looked at, so those stay.
fn leads_git_elsewhere(variable: &str) -> bool {
    [
        "GIT_CONFIG",
        "GIT_COMMON_DIR",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_REFERENCE_BACKEND",
        "GIT_SHALLOW_FILE",
        "GIT_GRAFT_FILE",
        // Another way to write where it starts, which `includeIf` would take into account.
        "PWD",
    ]
    .contains(&variable)
        || ["GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_", "GIT_TRACE"]
            .iter()
            .any(|p| variable.starts_with(p))
}

/// Where git runs. Only for places that [`may_run`] allowed.
#[derive(Clone, Copy)]
struct Repo<'a> {
    guard: &'a Guard,
    dir: &'a Path,
}

/// Runs git in `repo`; `None` if it could not run or exited with an error.
///
/// Repositories are not trusted: listing them must not run commands from their config.
fn git_bytes(repo: Repo, config: &[(String, &str)], args: &[&str]) -> Option<Vec<u8>> {
    let mut cmd = Command::new(find_program("git", &[])?);
    if repo.guard.active() {
        for (name, _) in std::env::vars_os() {
            if name.to_str().is_some_and(leads_git_elsewhere) {
                cmd.env_remove(name);
            }
        }
        cmd.env("HOME", repo.guard.home());
    }
    cmd.arg("-C")
        .arg(repo.dir)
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
fn git_with(repo: Repo, config: &[(String, &str)], args: &[&str]) -> Option<String> {
    let out = String::from_utf8(git_bytes(repo, config, args)?).ok()?;
    Some(out.trim_end().to_string())
}

fn git(repo: Repo, args: &[&str]) -> Option<String> {
    git_with(repo, &[], args)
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
fn without_filters(repo: Repo) -> Option<Vec<(String, &'static str)>> {
    if !reads_config_from_env(&git(repo, &["version"])?) {
        return None;
    }
    let keys = git(repo, &["config", "--null", "--name-only", "--list"])?;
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
fn points_to(repo: Repo, name: &str, prefix: &str) -> Option<String> {
    let full = git(repo, &["symbolic-ref", "-q", name])?;
    full.strip_prefix(prefix).map(str::to_string)
}

/// Only what `origin/HEAD` says: a branch called `main` need not be the default one.
fn default_branch(repo: Repo) -> Option<String> {
    points_to(repo, "refs/remotes/origin/HEAD", "refs/remotes/").filter(|r| {
        let full = format!("refs/remotes/{r}");
        git(repo, &["rev-parse", "-q", "--verify", &full]).is_some()
    })
}

/// Whether `status` may stay silent about edits, because files are marked `assume-unchanged`
/// or `skip-worktree`. Sparse checkouts mark the files they leave out; those do not exist.
fn hides_changes(repo: Repo) -> Option<bool> {
    let files = git_bytes(repo, &[], &["ls-files", "-v", "-z"])?;
    Some(files.split(|b| *b == 0).any(|entry| {
        match entry {
            [tag, b' ', path @ ..] => {
                tag.is_ascii_lowercase()
                    || *tag == b'S'
                        && repo
                            .dir
                            .join(OsStr::from_bytes(path))
                            .symlink_metadata()
                            .is_ok()
            }
            _ => false,
        }
    }))
}

pub fn inspect(guard: &Guard, root: &Path) -> GitInfo {
    if !may_run(guard, root) {
        return GitInfo {
            state: MergeState::Unknown,
            branch: None,
            base: None,
            commit: None,
            has_remote: None,
            uncommitted: None,
            unpushed: None,
        };
    }
    let repo = Repo { guard, dir: root };
    let base = default_branch(repo);
    let branch = points_to(repo, "HEAD", "refs/heads/");
    let own_tree = reads_own_tree(repo).unwrap_or(false);
    let tree = if own_tree {
        tree_state(repo).unwrap_or(Tree::Unknown)
    } else {
        Tree::Unknown
    };
    let state = match (&base, &branch) {
        (None, _) => MergeState::Unknown,
        (_, None) => MergeState::Detached,
        _ if !own_tree => MergeState::Unknown,
        (Some(base), Some(branch)) if is_long_lived(branch, base) => MergeState::LongLived,
        (Some(base), Some(branch)) => match tree {
            Tree::Clean => merge_state(repo, base, branch).unwrap_or(MergeState::Unknown),
            Tree::Dirty => MergeState::Dirty,
            Tree::FiltersNotRun => MergeState::FiltersNotRun,
            Tree::Unknown => MergeState::Unknown,
        },
    };
    let unpushed = git(
        repo,
        &["rev-list", "--count", "HEAD", "--not", "--remotes", "--"],
    );
    GitInfo {
        state,
        branch,
        base,
        commit: git(repo, &["rev-parse", "-q", "--verify", "HEAD"]),
        has_remote: has_remote(guard, root),
        uncommitted: match tree {
            Tree::Clean => Some(false),
            Tree::Dirty => Some(true),
            Tree::FiltersNotRun | Tree::Unknown => None,
        },
        unpushed: unpushed.map(|n| n != "0"),
    }
}

pub fn has_remote(guard: &Guard, dir: &Path) -> Option<bool> {
    if !may_run(guard, dir) {
        return None;
    }
    git(Repo { guard, dir }, &["remote"]).map(|r| !r.is_empty())
}

/// A branch somewhere else that a pull request for this checkout could come from.
/// `R` says where: the name (or URL) of a remote, and later its URLs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head<R> {
    pub remote: R,
    pub branch: String,
    /// The checked-out branch under its own name on the main remote, as opposed to another
    /// branch that happens to hold the same commit.
    pub own: bool,
}

/// Where the checkout was pushed to. URLs may contain credentials: do not print them.
pub struct Pushed {
    /// `origin`, or the only remote.
    pub main_url: String,
    pub heads: Vec<Head<Vec<String>>>,
    /// False when there may be others.
    pub complete: bool,
}

/// What git knows about remotes and their branches. Refs are full names.
#[derive(Debug, Clone, Default)]
struct RemoteRefs {
    branch: Option<String>,
    /// The ref of the default branch.
    default: Option<String>,
    main_remote: String,
    /// Remotes with their fetch refspecs.
    remotes: Vec<(String, Vec<String>)>,
    /// Remote and ref there that the branch is configured to follow or to be pushed to.
    configured: Vec<(String, String)>,
    /// Remote-tracking refs: all, those at HEAD, and those that contain it.
    all: Vec<String>,
    at_head: Vec<String>,
    containing: Vec<String>,
}

/// More branches than this are not worth a query each.
const MAX_HEADS: usize = 5;

impl RemoteRefs {
    /// The remote and the ref there that a remote-tracking ref stands for.
    fn source(&self, tracking: &str) -> Option<(&str, String)> {
        self.remotes.iter().find_map(|(name, specs)| {
            let there = specs.iter().find_map(|spec| {
                let (from, to) = spec.trim_start_matches('+').split_once(':')?;
                match to.split_once('*') {
                    Some((before, after)) => {
                        let rest = tracking.strip_prefix(before)?.strip_suffix(after)?;
                        Some(from.replacen('*', rest, 1))
                    }
                    None => (to == tracking).then(|| from.to_string()),
                }
            })?;
            Some((name.as_str(), there))
        })
    }

    /// Every branch elsewhere that may be this checkout under whatever name, and whether
    /// that is certain to be all of them.
    fn heads(&self) -> (Vec<Head<String>>, bool) {
        let mut heads: Vec<Head<String>> = Vec::new();
        let mut complete = true;
        let mut add = |remote: &str, branch: &str| {
            let head = Head {
                remote: remote.to_string(),
                branch: branch.to_string(),
                own: remote == self.main_remote && self.branch.as_deref() == Some(branch),
            };
            if !heads.contains(&head) {
                heads.push(head);
            }
        };
        let default = self.default.as_deref().and_then(|d| self.source(d));
        if let Some(branch) = &self.branch {
            add(&self.main_remote, branch);
        }
        for (remote, there) in &self.configured {
            // `.` follows a local branch. Following the default branch only says where the
            // work started, unless this is that branch.
            if remote == "."
                || default
                    .as_ref()
                    .is_some_and(|(r, t)| r == remote && t == there)
            {
                continue;
            }
            match there.strip_prefix("refs/heads/") {
                Some(branch) => add(remote, branch),
                None => complete = false,
            }
        }
        // Adds the branches behind `refs`. Whether each ref could be told, and whether one of
        // those that contain HEAD has been accounted for.
        let from_refs = |refs: &[&String], add: &mut dyn FnMut(&str, &str)| {
            let (mut all, mut located) = (true, false);
            for r in refs {
                match self.source(r) {
                    Some((remote, there)) => match there.strip_prefix("refs/heads/") {
                        Some(branch) => {
                            add(remote, branch);
                            located |= self.containing.contains(r);
                        }
                        // Copies of pull requests: the branch itself is somewhere else.
                        None if there.starts_with("refs/pull/") => {}
                        None => all = false,
                    },
                    None => all = false,
                }
            }
            (all, located)
        };
        let other = |r: &&String| Some(r.as_str()) != self.default.as_deref();
        let same_name = |r: &&String| {
            self.source(r).is_some_and(|(_, there)| {
                there.strip_prefix("refs/heads/") == self.branch.as_deref() && self.branch.is_some()
            })
        };
        let named: Vec<&String> = self.all.iter().filter(same_name).collect();
        let (_, by_name) = from_refs(&named, &mut add);
        let here: Vec<&String> = self.at_head.iter().filter(other).collect();
        let (all, by_commit) = from_refs(&here, &mut add);
        complete &= all;
        // Pushed under another name, where someone added more. Once the default branch has
        // the commit, every newer branch contains it too, which says nothing.
        let landed = self
            .default
            .as_ref()
            .is_some_and(|d| self.containing.contains(d));
        if !by_name && !by_commit && !landed {
            let newer: Vec<&String> = self.containing.iter().filter(other).collect();
            let (all, located) = from_refs(&newer, &mut add);
            // Something may have the commit, but not as a branch that can be named.
            complete &= all && (newer.is_empty() || located);
        }
        complete &= heads.len() <= MAX_HEADS;
        heads.truncate(MAX_HEADS);
        (heads, complete)
    }
}

/// `None` if there is no `origin` among several remotes, or git could not tell.
/// `info` is what [`inspect`] found, which says nothing where git may not run.
pub fn pushed(guard: &Guard, root: &Path, info: &GitInfo) -> Option<Pushed> {
    info.has_remote?;
    if !may_run(guard, root) {
        return None;
    }
    let root = Repo { guard, dir: root };
    let names = git(root, &["remote"])?;
    let names: Vec<&str> = names.lines().collect();
    let main_remote = match names[..] {
        [only] => only,
        _ => names.iter().copied().find(|n| *n == "origin")?,
    };
    // An unset key also counts as a failure.
    let config = |key: &str| -> Vec<String> {
        git(root, &["config", "--get-all", key])
            .map(|v| v.lines().map(str::to_string).collect())
            .unwrap_or_default()
    };
    let refs = |filter: &[&str]| -> Option<Vec<String>> {
        let mut args = vec!["for-each-ref", "--format=%(refname) %(symref)"];
        args.extend(filter);
        args.push("refs/remotes");
        let out = git(root, &args)?;
        // `origin/HEAD` is another name for a ref that is listed itself.
        let direct = out.lines().filter_map(|l| {
            let (name, target) = l.split_once(' ').unwrap_or((l, ""));
            target.is_empty().then(|| name.to_string())
        });
        Some(direct.collect())
    };
    let mut configured = Vec::new();
    if let Some(b) = &info.branch {
        let last = |key: String| config(&key).pop();
        if let (Some(remote), Some(there)) = (
            last(format!("branch.{b}.remote")),
            last(format!("branch.{b}.merge")),
        ) {
            configured.push((remote, there));
        }
        if let Some(remote) =
            last(format!("branch.{b}.pushRemote")).or_else(|| last("remote.pushDefault".into()))
        {
            configured.push((remote, format!("refs/heads/{b}")));
        }
    }
    let all = refs(&[]);
    let at_head = refs(&["--points-at", "HEAD"]);
    let containing = refs(&["--contains", "HEAD"]);
    let known = all.is_some() && at_head.is_some() && containing.is_some();
    let facts = RemoteRefs {
        branch: info.branch.clone(),
        default: info.base.as_ref().map(|b| format!("refs/remotes/{b}")),
        main_remote: main_remote.to_string(),
        remotes: names
            .iter()
            .map(|n| (n.to_string(), config(&format!("remote.{n}.fetch"))))
            .collect(),
        configured,
        all: all.unwrap_or_default(),
        at_head: at_head.unwrap_or_default(),
        containing: containing.unwrap_or_default(),
    };
    let (heads, complete) = facts.heads();
    // A remote can be fetched from one place and pushed to others. What is configured for a
    // branch may also be a URL instead of a remote.
    let urls = |remote: &str| -> Vec<String> {
        if !names.contains(&remote) {
            return vec![remote.to_string()];
        }
        let mut urls = Vec::new();
        for args in [
            &["remote", "get-url", "--", remote][..],
            &["remote", "get-url", "--push", "--all", "--", remote],
        ] {
            let out = git(root, args).unwrap_or_default();
            urls.extend(out.lines().map(str::to_string));
        }
        urls.sort();
        urls.dedup();
        urls
    };
    Some(Pushed {
        main_url: git(root, &["remote", "get-url", "--", main_remote])?,
        heads: heads
            .into_iter()
            .map(|h| Head {
                remote: urls(&h.remote),
                branch: h.branch,
                own: h.own,
            })
            .collect(),
        complete: complete && known,
    })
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
fn reads_own_tree(repo: Repo) -> Option<bool> {
    let Repo { guard, dir: root } = repo;
    // `core.worktree` can make git look at another directory than this one.
    let top = git(repo, &["rev-parse", "--show-toplevel"])?;
    if guard.canonicalize(Path::new(&top)).ok()? != guard.canonicalize(root).ok()? {
        return Some(false);
    }
    // `status` would run git inside submodules with their own config, and a submodule's
    // state says nothing about the project that contains it.
    let superproject = git(repo, &["rev-parse", "--show-superproject-working-tree"])?;
    Some(!root.join(".gitmodules").exists() && superproject.is_empty())
}

fn tree_state(repo: Repo) -> Option<Tree> {
    // Set the mode here: `status.showUntrackedFiles=no` would hide unfinished work.
    let status = [
        "status",
        "--porcelain",
        "-z",
        "--untracked-files=normal",
        "--ignore-submodules=dirty",
    ];
    let changes = git_with(repo, &without_filters(repo)?, &status)?;
    if !changes.is_empty() {
        return Some(if only_filtered_files(repo, &changes) {
            Tree::FiltersNotRun
        } else {
            Tree::Dirty
        });
    }
    Some(if hides_changes(repo)? {
        Tree::Unknown
    } else {
        Tree::Clean
    })
}

/// For a clean checkout.
fn merge_state(repo: Repo, base: &str, branch: &str) -> Option<MergeState> {
    let base = format!("refs/remotes/{base}");
    let ahead = git(repo, &["rev-list", "--count", &format!("{base}..HEAD")])?;
    if ahead != "0" {
        return Some(MergeState::Unmerged);
    }
    let head = git(repo, &["rev-parse", "HEAD"])?;
    // Merge commits keep the default branch as first parent, so commits that came in
    // through a merge are reachable but not on this chain.
    let log = git_bytes(
        repo,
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
            repo,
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
fn only_filtered_files(repo: Repo, changes: &str) -> bool {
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
    git(repo, &args).is_some_and(|out| {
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
pub fn is_tracked(guard: &Guard, project: &Path) -> bool {
    may_run(guard, project)
        && git_bytes(
            Repo {
                guard,
                dir: project,
            },
            &[],
            &["ls-files", "--", "."],
        )
        .is_some_and(|o| !o.is_empty())
}

/// The files in a folder that git tracks, or that it neither tracks nor ignores: more than
/// build output. Only their number and a fingerprint, because there can be very many.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitFiles {
    count: usize,
    /// Of their names, and of which of the tracked ones are changed.
    fingerprint: u64,
}

impl GitFiles {
    pub fn any(&self) -> bool {
        self.count > 0
    }
}

/// What the checkout around `artifact` knows about files in it. `None` if git cannot tell.
pub fn files_in(guard: &Guard, artifact: &Path) -> Option<GitFiles> {
    let project = artifact.parent()?;
    if !may_run(guard, project) {
        return None;
    }
    let name = artifact.file_name()?.to_str()?;
    let list = [
        "ls-files",
        "-z",
        "--cached",
        "--others",
        "--exclude-standard",
        "--",
        name,
    ];
    let repo = Repo {
        guard,
        dir: project,
    };
    let files = git_bytes(repo, &[], &list)?;
    let count = files.split(|b| *b == 0).filter(|f| !f.is_empty()).count();
    // Usually everything is ignored, and there is nothing more to ask.
    let changes = if count == 0 {
        Vec::new()
    } else {
        let status = [
            "status",
            "--porcelain",
            "-z",
            "--untracked-files=no",
            "--ignore-submodules=dirty",
            "--",
            name,
        ];
        git_bytes(repo, &without_filters(repo)?, &status)?
    };
    // FNV-1a: `apply` may be another build than the one that made the plan.
    let fingerprint = files
        .iter()
        .chain(&changes)
        .fold(0xcbf2_9ce4_8422_2325, |h: u64, b| {
            (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3)
        });
    Some(GitFiles { count, fingerprint })
}

/// True only when `project` is positively known to be part of a merged checkout.
pub fn is_merged(guard: &Guard, project: &Path) -> bool {
    checkout_root(guard, project).is_some_and(|r| inspect(guard, &r).state == MergeState::Merged)
        && is_tracked(guard, project)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::guard::tests::open_guard;
    use crate::guard::Os;

    #[test]
    fn the_folder_of_all_homes_is_no_checkout() {
        // `/Users/.git` is off limits by its name, but it is not there.
        let guard = Guard::new(Os::MacOs, Path::new("/Users/me"), &[], false);
        assert!(guard.try_enter(Path::new("/Users/.git")).is_err());
        assert!(!has_dot_git(&guard, Path::new("/Users")));
        assert!(repositories_above_are_open(
            &guard,
            Path::new("/Users/me/code/a")
        ));
    }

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
        let state = || inspect(open_guard(), &d).state;
        assert_eq!(state(), MergeState::Unmerged);

        merge_topic(&d);
        assert_eq!(state(), MergeState::Merged);
        assert!(is_merged(open_guard(), &d));
        // An untracked project in an ignored folder.
        assert!(!is_merged(open_guard(), &d.join("target")));
        assert_eq!(inspect(open_guard(), &d).branch.as_deref(), Some("topic"));
        assert_eq!(
            inspect(open_guard(), &d).base.as_deref(),
            Some("origin/main")
        );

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
    fn finds_the_branches_a_pull_request_could_come_from() {
        let refs = |names: &[&str]| -> Vec<String> {
            names.iter().map(|n| format!("refs/remotes/{n}")).collect()
        };
        let base = RemoteRefs {
            branch: Some("topic".into()),
            default: Some("refs/remotes/origin/main".into()),
            main_remote: "origin".into(),
            remotes: ["origin", "me"]
                .map(|r| {
                    let mut specs = vec![format!("+refs/heads/*:refs/remotes/{r}/*")];
                    specs.push(format!("+refs/pull/*/head:refs/remotes/{r}-pr/*"));
                    (r.to_string(), specs)
                })
                .into(),
            ..RemoteRefs::default()
        };
        let follow = |remote: &str, there: &str| vec![(remote.to_string(), there.to_string())];
        // (what git knows, branches besides the own one, all of them?)
        for (case, facts, want, complete) in [
            ("nowhere", base.clone(), vec![], true),
            (
                "same name",
                RemoteRefs {
                    all: refs(&["origin/main", "origin/topic"]),
                    at_head: refs(&["origin/topic"]),
                    containing: refs(&["origin/topic", "origin/child"]),
                    ..base.clone()
                },
                vec![],
                true,
            ),
            (
                "follows another name",
                RemoteRefs {
                    configured: follow("origin", "refs/heads/alias"),
                    ..base.clone()
                },
                vec!["origin alias"],
                true,
            ),
            (
                "started from the default branch",
                RemoteRefs {
                    configured: follow("origin", "refs/heads/main"),
                    ..base.clone()
                },
                vec![],
                true,
            ),
            (
                "follows a pull request",
                RemoteRefs {
                    configured: follow("origin", "refs/pull/1/head"),
                    ..base.clone()
                },
                vec![],
                false,
            ),
            (
                "pushed to a URL",
                RemoteRefs {
                    configured: follow("https://github.com/you/r", "refs/heads/topic"),
                    ..base.clone()
                },
                vec!["https://github.com/you/r topic"],
                true,
            ),
            (
                "pushed to a fork",
                RemoteRefs {
                    all: refs(&["origin/main", "me/topic"]),
                    at_head: refs(&["me/topic"]),
                    containing: refs(&["me/topic"]),
                    ..base.clone()
                },
                vec!["me topic"],
                true,
            ),
            (
                "git push origin HEAD:alias",
                RemoteRefs {
                    at_head: refs(&["origin/alias"]),
                    containing: refs(&["origin/alias"]),
                    ..base.clone()
                },
                vec!["origin alias"],
                true,
            ),
            (
                "the same without a branch",
                RemoteRefs {
                    branch: None,
                    at_head: refs(&["origin/alias"]),
                    containing: refs(&["origin/alias"]),
                    ..base.clone()
                },
                vec!["origin alias"],
                true,
            ),
            (
                "someone added to the alias",
                RemoteRefs {
                    all: refs(&["origin/topic", "origin/alias"]),
                    containing: refs(&["origin/alias"]),
                    ..base.clone()
                },
                vec!["origin alias"],
                true,
            ),
            (
                "too many could be it",
                RemoteRefs {
                    containing: refs(&["me/1", "me/2", "me/3", "me/4", "me/5", "me/6"]),
                    ..base.clone()
                },
                vec!["me 1", "me 2", "me 3", "me 4"],
                false,
            ),
            (
                "landed, so every newer branch has it",
                RemoteRefs {
                    containing: refs(&["origin/main", "origin/a", "origin/b"]),
                    ..base.clone()
                },
                vec![],
                true,
            ),
            (
                "only in a pull request",
                RemoteRefs {
                    at_head: refs(&["origin-pr/7"]),
                    containing: refs(&["origin-pr/7"]),
                    ..base.clone()
                },
                vec![],
                false,
            ),
            (
                "a ref of no known remote",
                RemoteRefs {
                    at_head: refs(&["gone/topic", "origin/topic"]),
                    containing: refs(&["gone/topic", "origin/topic"]),
                    ..base.clone()
                },
                vec![],
                false,
            ),
        ] {
            let (heads, all) = facts.heads();
            let own = heads.iter().filter(|h| h.own).count();
            assert_eq!(own, facts.branch.iter().count(), "{case}");
            let others: Vec<String> = heads
                .iter()
                .filter(|h| !h.own)
                .map(|h| format!("{} {}", h.remote, h.branch))
                .collect();
            assert_eq!(
                (others, all),
                (want.iter().map(|s| s.to_string()).collect(), complete),
                "{case}"
            );
        }
    }

    #[test]
    fn reads_where_a_checkout_was_pushed() {
        let d = repo("pushed");
        let found = || {
            let p = pushed(open_guard(), &d, &inspect(open_guard(), &d)).unwrap();
            let mut v: Vec<String> = p
                .heads
                .iter()
                .map(|h| format!("{} {}", h.remote.join(","), h.branch))
                .collect();
            v.sort();
            (v, p.complete)
        };
        let all = |v: &[&str]| (v.iter().map(|s| s.to_string()).collect::<Vec<_>>(), true);
        assert!(pushed(open_guard(), &d, &inspect(open_guard(), &d)).is_none());
        run(&d, &["remote", "add", "origin", "https://h.example/o/r"]);
        assert_eq!(found(), all(&["https://h.example/o/r topic"]));

        // `git push origin HEAD:alias` leaves only this behind.
        run(&d, &["update-ref", "refs/remotes/origin/alias", "topic"]);
        let own = "https://h.example/o/r topic";
        assert_eq!(found(), all(&["https://h.example/o/r alias", own]));
        run(&d, &["update-ref", "-d", "refs/remotes/origin/alias"]);

        run(&d, &["remote", "add", "me", "https://h.example/me/r"]);
        run(&d, &["config", "branch.topic.pushRemote", "me"]);
        assert_eq!(found(), all(&["https://h.example/me/r topic", own]));
        run(&d, &["config", "--unset", "branch.topic.pushRemote"]);
        run(&d, &["config", "branch.topic.remote", "origin"]);
        run(&d, &["config", "branch.topic.merge", "refs/heads/other"]);
        assert_eq!(found(), all(&["https://h.example/o/r other", own]));
        run(&d, &["config", "branch.topic.merge", "refs/heads/topic"]);
        run(
            &d,
            &["config", "remote.origin.pushurl", "https://h.example/me/r"],
        );
        assert_eq!(
            found(),
            all(&["https://h.example/me/r,https://h.example/o/r topic"])
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn does_not_guess_the_default_branch() {
        let d = repo("no-origin-head");
        merge_topic(&d);
        run(&d, &["symbolic-ref", "-d", "refs/remotes/origin/HEAD"]);
        assert_eq!(inspect(open_guard(), &d).state, MergeState::Unknown);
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
        assert_eq!(inspect(open_guard(), &d).state, MergeState::Unknown);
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
            assert_eq!(inspect(open_guard(), &d).state, MergeState::Unknown, "{on}");
            std::fs::write(d.join("Cargo.toml"), "").unwrap();
            run(&d, &["update-index", off, "Cargo.toml"]);
            assert_eq!(inspect(open_guard(), &d).state, MergeState::Merged, "{off}");
        }
        // Left out by a sparse checkout.
        run(&d, &["update-index", "--skip-worktree", "Cargo.toml"]);
        std::fs::remove_file(d.join("Cargo.toml")).unwrap();
        assert_eq!(inspect(open_guard(), &d).state, MergeState::Merged);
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
        assert_eq!(inspect(open_guard(), &d).state, MergeState::Unmerged);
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
        assert_eq!(inspect(open_guard(), &d).state, MergeState::Merged);
        run(&d, &["checkout", "-qb", "child"]);
        assert_eq!(inspect(open_guard(), &d).state, MergeState::NoOwnCommits);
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
        assert_eq!(inspect(open_guard(), &d).state, MergeState::Merged);

        run(&d, &["checkout", "-qb", "empty", "topic~1"]);
        run(&d, &["rebase", "-q", "topic"]);
        assert_eq!(inspect(open_guard(), &d).state, MergeState::NoOwnCommits);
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
            Repo {
                guard: open_guard(),
                dir: &d,
            },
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
        assert_eq!(inspect(open_guard(), &d).state, MergeState::NoOwnCommits);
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
        assert_eq!(inspect(open_guard(), &d).state, MergeState::Merged);
        std::fs::OpenOptions::new()
            .append(true)
            .open(d.join(".git/config"))
            .unwrap()
            .write_all(b"[filter \"a\xff\"]\n\tclean = false\n")
            .unwrap();
        assert_eq!(inspect(open_guard(), &d).state, MergeState::Unknown);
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
        assert_eq!(inspect(open_guard(), &d).state, MergeState::FiltersNotRun);
        std::fs::write(d.join("b.txt"), "two").unwrap();
        assert_eq!(inspect(open_guard(), &d).state, MergeState::Dirty);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn reads_config_files_as_git_does() {
        let d = std::env::temp_dir().join(format!("ds-git-config-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let file = d.join("config");
        let text = "# c [x]\n[core] excludesFile = \"~/a b\"/c  ; no\n\tworktree=../x\\\n y \n\
                    [includeIf \"gitdir:~/w \\\"q\\\\/\"]\r\n  PATH = \"p#1\" # no\r\n\
                    [Include]path=a\\tb\n\tflag\n[a.B \"C\"]\n k = \"  s \"  t  ";
        std::fs::write(&file, text).unwrap();
        // Section, subsection, key, value; `git config --list` says the same.
        let expected = [
            ("core", "", "excludesfile", "~/a b/c"),
            ("core", "", "worktree", "../x y"),
            ("includeif", "gitdir:~/w \"q\\/", "path", "p#1"),
            ("include", "", "path", "a\tb"),
            ("include", "", "flag", ""),
            ("a.b", "C", "k", "  s   t"),
        ];
        let got = config_entries(text).unwrap();
        let got: Vec<_> = got
            .iter()
            .map(|e| {
                (
                    e.section.as_str(),
                    e.subsection.as_str(),
                    e.key.as_str(),
                    e.value.as_str(),
                )
            })
            .collect();
        assert_eq!(got, expected);
        let out = Command::new("git")
            .args(["config", "--no-includes", "--null", "--list", "--file"])
            .arg(&file)
            .output()
            .unwrap();
        let theirs = String::from_utf8(out.stdout).unwrap();
        let ours = expected.map(|(section, sub, key, value)| {
            let dot = if sub.is_empty() { "" } else { "." };
            let value = if key == "flag" {
                String::new()
            } else {
                format!("\n{value}")
            };
            format!("{section}{dot}{sub}.{key}{value}\0")
        });
        assert_eq!(theirs, ours.concat());
        for invalid in [
            "[core",
            "[core]\nx = \"a\n",
            "[core]\nx = \\q\n",
            "[core]\n= 1\n",
            "?",
        ] {
            assert_eq!(config_entries(invalid), None, "{invalid}");
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn conditions_for_other_checkouts() {
        let guard = Guard::new(crate::guard::Os::MacOs, Path::new("/Users/me"), &[], false);
        let settings = Settings {
            guard: &guard,
            root: Path::new("/Users/me/code/a"),
            git_dirs: vec!["/Users/me/code/a/.git".into()],
        };
        for (condition, elsewhere) in [
            ("gitdir:~/work/", true),
            ("gitdir:~/work/**", true),
            ("gitdir/i:~/Documents/", true),
            ("gitdir:/Users/me/work", true),
            ("gitdir:~/code/a-b/", true),
            ("gitdir:~/code/", false),
            ("gitdir:~/CODE/", false),
            ("gitdir:~/", false),
            ("gitdir:/", false),
            ("gitdir:/System/Volumes/Data/Users/me/code/", false),
            ("gitdir:~/code/a/.git", false),
            // Not certain.
            ("gitdir:work/", false),
            ("gitdir:./work/", false),
            ("gitdir:~/w*/", false),
            ("gitdir:~/work/../code/", false),
            ("gitdir:~you/work/", false),
            ("onbranch:main", false),
            ("hasconfig:remote.*.url:https://x/**", false),
            ("GITDIR:~/work/", false),
            ("", false),
        ] {
            assert_eq!(
                settings.is_for_elsewhere(condition),
                elsewhere,
                "{condition}"
            );
        }
    }

    #[test]
    fn checkout_root_follows_symlinks() {
        let d = repo("link");
        let link = d.with_extension("link");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(d.join("target"), &link).unwrap();
        assert_eq!(checkout_root(open_guard(), &link), d.canonicalize().ok());
        std::fs::remove_file(&link).unwrap();
        std::fs::remove_dir_all(&d).unwrap();
    }
}
