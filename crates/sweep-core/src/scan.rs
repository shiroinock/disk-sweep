use crate::guard::{Blocked, Scope};
use crate::index::{self, DirRec, Index, BIG_FILE_BYTES, MIN_RECORD_BYTES};
use crate::model::{DenyReason, ScanNode, ScanReport, Unmeasured};
use crate::platform::{Changes, Platform};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheMode {
    /// Never read or write the index.
    Off,
    /// Reuse the index when it is younger than `max_age_secs`, then refresh it.
    Use,
    /// Ignore the stored index, scan everything, write a new one.
    Refresh,
}

pub struct ScanOptions {
    /// How many levels of children to keep in the output (sizes always cover the full tree).
    pub depth: usize,
    /// Children kept per level, largest first.
    pub top: usize,
    /// Do not cross into other filesystems.
    pub one_filesystem: bool,
    pub cache: CacheMode,
    pub max_age_secs: u64,
    /// Stop here and report what is known by then.
    pub deadline: Option<Instant>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            depth: 2,
            top: 15,
            one_filesystem: true,
            cache: CacheMode::Use,
            max_age_secs: 7 * 86400,
            deadline: None,
        }
    }
}

/// How the index was used, so an agent can judge freshness.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheReport {
    /// "fresh" (full walk), "journal" (change journal since last scan) or "mtime" (directory mtimes).
    pub strategy: String,
    pub index_age_secs: Option<u64>,
    pub reused_dirs: u64,
    pub rescanned_dirs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index_path: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

enum Strategy {
    Fresh,
    Journal(Changes),
    Mtime,
}

struct Ctx<'a> {
    scope: &'a Scope<'a>,
    opts: &'a ScanOptions,
    dev: u64,
    old: Option<&'a Index>,
    strategy: Strategy,
    seen_inodes: Mutex<Links>,
    /// See [`measure_since`].
    before: Option<&'a Removals>,
    /// Another file system was met inside, and left out.
    other_filesystem: AtomicBool,
    /// Something called `.git` was met inside.
    repository: AtomicBool,
    updates: Mutex<HashMap<PathBuf, DirRec>>,
    reused: AtomicU64,
    rescanned: AtomicU64,
    /// Newest file times, for [`measure`].
    times: Option<Times>,
}

/// Files with several links, by device and inode, and when their status last changed.
pub type Links = HashMap<(u64, u64), i64>;

/// What removals of our own changed about things that are still there.
#[derive(Default)]
pub struct Removals {
    /// Files with several links in what was removed, as they were before.
    pub links: Links,
    /// Directories something was removed from, by device and inode: the modification time
    /// this left behind, and the one that counts instead.
    dirs: HashMap<(u64, u64), (i64, i64)>,
}

impl Removals {
    /// Modification time of a directory, unless that is from a removal of our own.
    fn dir_mtime_ns(&self, meta: &std::fs::Metadata) -> i64 {
        let now = mtime_ns(meta);
        match self.dirs.get(&(meta.dev(), meta.ino())) {
            Some((ours, before)) if *ours == now => *before,
            _ => now,
        }
    }

    /// Runs `remove`, which takes entries out of `dir`.
    pub fn removing_from<T>(&mut self, dir: &Path, remove: impl FnOnce() -> T) -> T {
        let before = std::fs::symlink_metadata(dir).map(|m| self.dir_mtime_ns(&m));
        let result = remove();
        if let (Ok(before), Ok(m)) = (before, std::fs::symlink_metadata(dir)) {
            self.dirs.insert((m.dev(), m.ino()), (mtime_ns(&m), before));
        }
        result
    }
}

fn mtime_ns(meta: &std::fs::Metadata) -> i64 {
    meta.mtime() * 1_000_000_000 + meta.mtime_nsec()
}

#[derive(Default)]
struct Times {
    used: AtomicI64,
    modified: AtomicI64,
    dirs_modified_ns: AtomicI64,
}

/// Entries directly inside one directory.
struct Direct {
    bytes: u64,
    files: u64,
    nodes: Vec<ScanNode>,
    top_files: Vec<(PathBuf, u64)>,
    denied: Vec<(PathBuf, DenyReason)>,
    subdirs: Vec<PathBuf>,
    incomplete: bool,
}

/// Result of walking one directory: the display node plus everything needed for its record.
struct Walked {
    node: ScanNode,
    top_files: Vec<(PathBuf, u64)>,
    denied: Vec<(PathBuf, DenyReason)>,
}

fn is_past(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|d| Instant::now() >= d)
}

/// Collects `entries` until the deadline. Returns whether some may be missing.
fn list<T>(entries: impl Iterator<Item = T>, deadline: Option<Instant>) -> (Vec<T>, bool) {
    let mut out = Vec::new();
    for e in entries {
        out.push(e);
        if is_past(deadline) {
            return (out, true);
        }
    }
    (out, false)
}

/// How long to wait for the change journal. Without it the scan can still go by directory
/// times, so leave half of the time for that.
fn journal_deadline(now: Instant, deadline: Option<Instant>) -> Option<Instant> {
    deadline.map(|d| now + d.saturating_duration_since(now) / 2)
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn scan(scope: &Scope, opts: &ScanOptions, platform: &dyn Platform) -> ScanReport {
    let start = Instant::now();
    let root = scope.path();
    let guard = scope.guard();
    let journal = platform.journal();
    let token = journal.and_then(|j| j.token(root));

    let old = if opts.cache == CacheMode::Use {
        index::load(root, guard)
    } else {
        None
    };
    let age = old
        .as_ref()
        .map(|i| now_unix().saturating_sub(i.created_unix));
    let old = old.filter(|_| age.unwrap_or(u64::MAX) <= opts.max_age_secs);

    let mut note = None;
    let mut changes_cut_short = false;
    let strategy = match &old {
        None => Strategy::Fresh,
        Some(idx) => match (journal, idx.journal_token.as_deref()) {
            (Some(j), Some(t)) => {
                let until = journal_deadline(Instant::now(), opts.deadline);
                match j.changes_since(root, t, until) {
                    Some(ch) => Strategy::Journal(ch),
                    None => {
                        changes_cut_short = is_past(until);
                        note = Some("change journal unavailable for this interval; fell back to directory mtimes".into());
                        Strategy::Mtime
                    }
                }
            }
            _ => Strategy::Mtime,
        },
    };
    let strategy_name = match strategy {
        Strategy::Fresh => "fresh",
        Strategy::Journal(_) => "journal",
        Strategy::Mtime => "mtime",
    };
    if matches!(strategy, Strategy::Mtime) && note.is_none() {
        note = Some("files modified in place inside an unchanged directory are not re-measured; use --refresh for exact numbers".into());
    }

    let dev = std::fs::symlink_metadata(root)
        .map(|m| m.dev())
        .unwrap_or(0);
    let ctx = Ctx {
        scope,
        opts,
        dev,
        old: old.as_ref(),
        strategy,
        seen_inodes: Mutex::default(),
        before: None,
        other_filesystem: AtomicBool::new(false),
        repository: AtomicBool::new(false),
        updates: Mutex::new(HashMap::new()),
        reused: AtomicU64::new(0),
        rescanned: AtomicU64::new(0),
        times: None,
    };
    let w = walk(root, opts.depth, &ctx, false);
    let Ctx {
        updates,
        reused,
        rescanned,
        ..
    } = ctx;

    let mut index_path = None;
    // Records are only right together. A file with several links counts in the directory that
    // was reached first; next to a record of that one, a scan of the others would count it
    // again. So an incomplete scan leaves the old index, if any, as it is. So does one without
    // time for the change journal: with a new token, what it missed would never be looked at.
    if opts.cache != CacheMode::Off && !w.node.incomplete && !changes_cut_short {
        let mut dirs = old.map(|i| i.dirs).unwrap_or_default();
        dirs.extend(updates.into_inner().unwrap());
        index::prune(&mut dirs, root);
        let idx = Index {
            version: index::INDEX_VERSION,
            root: root.to_path_buf(),
            created_unix: now_unix(),
            euid: unsafe { libc::geteuid() },
            journal_token: token,
            dirs,
        };
        index_path = index::save(&idx, guard).ok();
    }

    let mut raw = w.denied;
    raw.sort();
    let (left_out, raw): (Vec<_>, Vec<_>) = collapse(raw)
        .into_iter()
        .partition(|(_, r)| *r == DenyReason::Protected);
    // Here, because parts taken from the index were not looked at in this run.
    for (p, _) in &left_out {
        if let Some(place) = scope.blocked(p) {
            guard.leave_out(p, place, None);
        }
    }
    let unmeasured = raw
        .into_iter()
        .map(|(path, reason)| {
            let (hint, suggested_command) = platform.deny_hint(&path, reason);
            Unmeasured {
                path,
                reason,
                hint,
                suggested_command,
            }
        })
        .collect();

    ScanReport {
        root: w.node,
        unmeasured,
        largest_files: w.top_files,
        elapsed_ms: start.elapsed().as_millis(),
        cache: CacheReport {
            strategy: strategy_name.into(),
            index_age_secs: age,
            reused_dirs: reused.into_inner(),
            rescanned_dirs: rescanned.into_inner(),
            index_path,
            note,
        },
    }
}

/// Drop entries nested under an already-listed unreadable path.
fn collapse(v: Vec<(PathBuf, DenyReason)>) -> Vec<(PathBuf, DenyReason)> {
    let mut out: Vec<(PathBuf, DenyReason)> = Vec::new();
    for (p, r) in v {
        if out.last().map(|(q, _)| p.starts_with(q)).unwrap_or(false) {
            continue;
        }
        out.push((p, r));
    }
    out
}

fn classify_err(e: &std::io::Error) -> DenyReason {
    if e.get_ref().is_some_and(|e| e.is::<Blocked>()) {
        return DenyReason::Protected;
    }
    match e.raw_os_error() {
        Some(libc::EACCES) => DenyReason::Permission,
        Some(libc::EPERM) => DenyReason::Privacy,
        _ => DenyReason::Other,
    }
}

fn leaf(path: &Path, bytes: u64, files: u64) -> ScanNode {
    ScanNode {
        path: path.to_path_buf(),
        bytes,
        files,
        incomplete: false,
        children: vec![],
    }
}

fn denied(path: &Path, e: &std::io::Error, own: u64) -> Walked {
    Walked {
        node: leaf(path, own, 0),
        top_files: vec![],
        denied: vec![(path.to_path_buf(), classify_err(e))],
    }
}

/// Is `p` or anything below it in `set`? Descendants sort right after their ancestor.
fn touches(set: &std::collections::BTreeSet<PathBuf>, p: &Path) -> bool {
    set.range(p.to_path_buf()..)
        .next()
        .is_some_and(|d| d.starts_with(p))
}

fn under_any(set: &std::collections::BTreeSet<PathBuf>, p: &Path) -> bool {
    p.ancestors().any(|a| set.contains(a))
}

/// Rebuild a display node purely from the stored index.
fn node_from_index(
    idx: &Index,
    path: &Path,
    rec: &DirRec,
    depth_left: usize,
    top: usize,
) -> ScanNode {
    let mut children = Vec::new();
    if depth_left > 0 {
        for name in &rec.subdirs {
            let p = path.join(name);
            if let Some(r) = idx.dirs.get(&p) {
                children.push(node_from_index(idx, &p, r, depth_left - 1, top));
            }
        }
        for (f, b) in &rec.top_files {
            if f.parent() == Some(path) {
                children.push(leaf(f, *b, 1));
            }
        }
        children.sort_by_key(|x| std::cmp::Reverse(x.bytes));
        children.truncate(top);
    }
    ScanNode {
        path: path.to_path_buf(),
        bytes: rec.total_bytes,
        files: rec.total_files,
        incomplete: false,
        children,
    }
}

fn walk(path: &Path, depth_left: usize, ctx: &Ctx, force_fresh: bool) -> Walked {
    if is_past(ctx.opts.deadline) {
        let mut node = leaf(path, 0, 0);
        node.incomplete = true;
        return Walked {
            node,
            top_files: vec![],
            denied: vec![],
        };
    }
    let old_rec = if force_fresh {
        None
    } else {
        ctx.old.and_then(|i| i.dirs.get(path))
    };

    // By its name alone, before anything looks at it.
    if ctx.scope.blocked(path).is_some() {
        return Walked {
            node: leaf(path, 0, 0),
            top_files: vec![],
            denied: vec![(path.to_path_buf(), DenyReason::Protected)],
        };
    }
    // Journal says nothing under here changed: reuse the whole subtree without touching disk.
    if let (Strategy::Journal(ch), Some(rec), Some(idx)) = (&ctx.strategy, old_rec, ctx.old) {
        if !touches(&ch.dirs, path)
            && !touches(&ch.recursive, path)
            && !under_any(&ch.recursive, path)
        {
            ctx.reused.fetch_add(1, Ordering::Relaxed);
            return Walked {
                node: node_from_index(idx, path, rec, depth_left, ctx.opts.top),
                top_files: rec.top_files.clone(),
                denied: rec.denied.clone(),
            };
        }
    }
    let force_fresh = force_fresh
        || matches!(&ctx.strategy, Strategy::Journal(ch) if under_any(&ch.recursive, path));

    // A directory, or a file in linked worktrees and submodules.
    if path.file_name().is_some_and(|n| n == ".git") {
        ctx.repository.store(true, Ordering::Relaxed);
    }
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => return denied(path, &e, 0),
    };
    let own = meta.blocks() * 512;
    if !meta.is_dir() {
        let id = (meta.dev(), meta.ino());
        let ctime = ctx.before.and_then(|b| b.links.get(&id).copied());
        let ctime = ctime.unwrap_or(meta.ctime());
        // Directories do not count: listing them, as a scan does, updates their access time.
        if let Some(t) = &ctx.times {
            let used = meta.mtime().max(ctime).max(meta.atime());
            t.used.fetch_max(used, Ordering::Relaxed);
            t.modified.fetch_max(meta.mtime(), Ordering::Relaxed);
        }
        if meta.nlink() > 1 && !ctx.seen_inodes.lock().unwrap().insert(id, ctime).is_none() {
            return Walked {
                node: leaf(path, 0, 0),
                top_files: vec![],
                denied: vec![],
            };
        }
        let top = if own >= BIG_FILE_BYTES {
            vec![(path.to_path_buf(), own)]
        } else {
            vec![]
        };
        return Walked {
            node: leaf(path, own, 1),
            top_files: top,
            denied: vec![],
        };
    }
    if ctx.opts.one_filesystem && meta.dev() != ctx.dev {
        ctx.other_filesystem.store(true, Ordering::Relaxed);
        return Walked {
            node: leaf(path, 0, 0),
            top_files: vec![],
            denied: vec![],
        };
    }
    let mtime_ns = mtime_ns(&meta);
    if let Some(t) = &ctx.times {
        let modified = ctx.before.map_or(mtime_ns, |b| b.dir_mtime_ns(&meta));
        t.dirs_modified_ns.fetch_max(modified, Ordering::Relaxed);
    }

    // Can we trust the stored direct-file totals for this directory?
    let reuse_direct = !force_fresh
        && old_rec.is_some_and(|r| match &ctx.strategy {
            Strategy::Journal(ch) => !ch.dirs.contains(path) && r.mtime_ns == mtime_ns,
            Strategy::Mtime => r.mtime_ns == mtime_ns,
            Strategy::Fresh => false,
        });

    let Direct {
        bytes: direct_bytes,
        files: direct_files,
        mut nodes,
        mut top_files,
        denied: mut denied_list,
        subdirs,
        mut incomplete,
    } = if reuse_direct {
        let r = old_rec.unwrap();
        ctx.reused.fetch_add(1, Ordering::Relaxed);
        let direct_top: Vec<(PathBuf, u64)> = r
            .top_files
            .iter()
            .filter(|(f, _)| f.parent() == Some(path))
            .cloned()
            .collect();
        Direct {
            bytes: r.direct_bytes,
            files: r.direct_files,
            nodes: direct_top.iter().map(|(f, b)| leaf(f, *b, 1)).collect(),
            top_files: direct_top,
            // Such as a link to another disk. Folders are looked at again below.
            denied: r
                .denied
                .iter()
                .filter(|(p, why)| *why == DenyReason::Protected && p.parent() == Some(path))
                .cloned()
                .collect(),
            subdirs: r.subdirs.iter().map(|s| path.join(s)).collect(),
            incomplete: false,
        }
    } else {
        ctx.rescanned.fetch_add(1, Ordering::Relaxed);
        let entries = match ctx.scope.read_dir(path) {
            Ok(rd) => rd.filter_map(|e| e.ok()),
            Err(e) => return denied(path, &e, own),
        };
        let with_type = entries.map(|e| (e.file_type().is_ok_and(|t| t.is_dir()), e.path()));
        let (entries, cut_short) = list(with_type, ctx.opts.deadline);
        let (dirs, files): (Vec<_>, Vec<_>) = entries.into_iter().partition(|(dir, _)| *dir);
        let paths = |v: Vec<(bool, PathBuf)>| v.into_iter().map(|(_, p)| p).collect::<Vec<_>>();
        let (dirs, files) = (paths(dirs), paths(files));
        let results: Vec<Walked> = files.par_iter().map(|p| walk(p, 0, ctx, true)).collect();
        let mut d = Direct {
            bytes: 0,
            files: 0,
            nodes: vec![],
            top_files: vec![],
            denied: vec![],
            subdirs: dirs,
            incomplete: cut_short,
        };
        for r in results {
            d.bytes += r.node.bytes;
            d.files += r.node.files;
            d.incomplete |= r.node.incomplete;
            d.top_files.extend(r.top_files);
            d.denied.extend(r.denied);
            d.nodes.push(r.node);
        }
        d
    };

    let next = depth_left.saturating_sub(1);
    let kids: Vec<Walked> = subdirs
        .par_iter()
        .map(|p| walk(p, next, ctx, force_fresh))
        .collect();
    let mut total_bytes = own + direct_bytes;
    let mut total_files = direct_files;
    let mut dir_nodes = Vec::with_capacity(kids.len());
    for k in kids {
        total_bytes += k.node.bytes;
        total_files += k.node.files;
        incomplete |= k.node.incomplete;
        index::merge_top(&mut top_files, &k.top_files);
        denied_list.extend(k.denied);
        dir_nodes.push(k.node);
    }
    top_files.sort_by_key(|x| std::cmp::Reverse(x.1));
    top_files.truncate(index::TOP_FILES);

    if ctx.opts.cache != CacheMode::Off
        && !incomplete
        && (total_bytes >= MIN_RECORD_BYTES || depth_left == ctx.opts.depth)
    {
        let names = subdirs
            .iter()
            .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .collect();
        ctx.updates.lock().unwrap().insert(
            path.to_path_buf(),
            DirRec {
                mtime_ns,
                direct_bytes,
                direct_files,
                total_bytes,
                total_files,
                subdirs: names,
                top_files: top_files.clone(),
                denied: denied_list.clone(),
            },
        );
    }

    let mut children = Vec::new();
    if depth_left > 0 {
        children.append(&mut dir_nodes);
        children.append(&mut nodes);
        children.sort_by_key(|x| std::cmp::Reverse(x.bytes));
        children.truncate(ctx.opts.top);
        children.retain(|k| k.bytes > 0 || k.incomplete);
    }
    Walked {
        node: ScanNode {
            path: path.to_path_buf(),
            bytes: total_bytes,
            files: total_files,
            incomplete,
            children,
        },
        top_files,
        denied: denied_list,
    }
}

pub struct Measured {
    pub bytes: u64,
    /// Set when part of it could not be read, so the rest may be incomplete.
    pub denied: Option<DenyReason>,
    /// Locations inside that macOS protects were left out.
    pub protected: bool,
    /// Another file system is mounted inside. It was not measured, but deleting would empty it.
    pub other_filesystem: bool,
    /// There is a git repository inside, or it is one.
    pub repository: bool,
    /// Its files that have several links.
    pub links: Links,
    /// When any file was last read, written or linked. File systems mounted with `noatime`
    /// do not record reads.
    pub last_used: Option<i64>,
    /// When the contents of any file last changed.
    pub last_modified: Option<i64>,
    /// When entries were last added to, removed from or renamed in any directory, in
    /// nanoseconds. Only for noticing changes: it is no sign of use.
    pub dirs_modified_ns: Option<i64>,
}

impl Measured {
    /// For what is off limits as a whole.
    pub fn left_out() -> Self {
        Self {
            bytes: 0,
            denied: Some(DenyReason::Protected),
            protected: true,
            other_filesystem: false,
            repository: false,
            links: Links::new(),
            last_used: None,
            last_modified: None,
            dirs_modified_ns: None,
        }
    }
}

/// Totals only, no children, no index.
pub fn measure(scope: &Scope) -> Measured {
    measure_since(scope, None)
}

/// Like [`measure`], after removals of our own. Files that lost a link to them, and directories
/// that lost an entry, were not used by that: the times noted in `before` count for those.
pub fn measure_since(scope: &Scope, before: Option<&Removals>) -> Measured {
    let path = scope.path();
    let opts = ScanOptions {
        depth: 0,
        top: 0,
        one_filesystem: true,
        cache: CacheMode::Off,
        max_age_secs: 0,
        deadline: None,
    };
    let dev = std::fs::symlink_metadata(path)
        .map(|m| m.dev())
        .unwrap_or(0);
    let ctx = Ctx {
        scope,
        opts: &opts,
        dev,
        old: None,
        strategy: Strategy::Fresh,
        seen_inodes: Mutex::default(),
        before,
        other_filesystem: AtomicBool::new(false),
        repository: AtomicBool::new(false),
        updates: Mutex::new(HashMap::new()),
        reused: AtomicU64::new(0),
        rescanned: AtomicU64::new(0),
        times: Some(Times::default()),
    };
    let w = walk(path, 0, &ctx, true);
    let times = ctx.times.unwrap_or_default();
    let left_out = w.denied.iter().filter(|d| d.1 == DenyReason::Protected);
    for (p, _) in left_out.clone() {
        if let Some(place) = scope.blocked(p) {
            scope.guard().leave_out(p, place, None);
        }
    }
    let protected = left_out.count() > 0;
    let known = |t: AtomicI64| Some(t.into_inner()).filter(|t| *t > 0);
    Measured {
        bytes: w.node.bytes,
        denied: w.denied.first().map(|(_, r)| *r),
        protected,
        other_filesystem: ctx.other_filesystem.into_inner(),
        repository: ctx.repository.into_inner(),
        links: ctx.seen_inodes.into_inner().unwrap(),
        last_used: known(times.used),
        last_modified: known(times.modified),
        dirs_modified_ns: known(times.dirs_modified_ns),
    }
}

/// Whether `path` itself is a symbolic link, also when it is written with a slash at the end.
pub fn is_link(path: &Path) -> bool {
    let plain: PathBuf = path.components().collect();
    std::fs::symlink_metadata(plain).is_ok_and(|m| m.is_symlink())
}

/// Whole days between a file time and now. Times in the future count as now.
pub fn days_since(unix: i64) -> u64 {
    (now_unix() as i64 - unix).max(0) as u64 / 86400
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::guard::tests::{open_guard, scope};
    use crate::platform::GenericPlatform;
    use std::time::Duration;

    /// One for all tests, since they share the environment variable that names it.
    fn test_cache() -> PathBuf {
        std::env::temp_dir().join(format!("ds-scan-cache-{}", std::process::id()))
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ds-scan-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Another file system mounted on a directory until this is dropped.
    pub(crate) struct Mounted(PathBuf);

    impl Mounted {
        /// `None` where that is not allowed: it takes root on Linux.
        pub(crate) fn on(dir: &Path) -> Option<Self> {
            let mount = |cmd: &str, args: &[&str]| {
                let mut c = std::process::Command::new(cmd);
                c.args(args).arg(dir).stderr(std::process::Stdio::null());
                c.status().is_ok_and(|s| s.success())
            };
            (cfg!(target_os = "linux") && mount("mount", &["-t", "tmpfs", "tmpfs"]))
                .then(|| Self(dir.into()))
        }
    }

    impl Drop for Mounted {
        fn drop(&mut self) {
            let _ = std::process::Command::new("umount").arg(&self.0).status();
        }
    }

    /// A directory that always has another file system inside, if this machine has one.
    pub(crate) fn with_mount_inside() -> Option<&'static Path> {
        let dev = |p: &str| std::fs::symlink_metadata(p).map(|m| m.dev()).ok();
        (dev("/dev/shm")? != dev("/dev")?).then_some(Path::new("/dev"))
    }

    #[test]
    fn measure_notices_other_file_systems() {
        let d = tmp("mounts");
        std::fs::create_dir_all(d.join("a/b")).unwrap();
        assert!(!measure(&scope(&d)).other_filesystem);
        if let Some(_mounted) = Mounted::on(&d.join("a/b")) {
            std::fs::write(d.join("a/b/f"), "").unwrap();
            assert!(measure(&scope(&d)).other_filesystem);
            // Being one is fine.
            assert!(!measure(&scope(&d.join("a/b"))).other_filesystem);
        }
        if let Some(p) = with_mount_inside() {
            assert!(measure(&scope(p)).other_filesystem);
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn links_are_recognised_however_they_are_written() {
        let d = tmp("is-link");
        std::os::unix::fs::symlink(&d, d.join("l")).unwrap();
        assert!(is_link(&d.join("l")) && is_link(&d.join("l/")) && is_link(&d.join("l/.")));
        assert!(!is_link(&d) && !is_link(&d.join("l/l/..")) && !is_link(&d.join("none")));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn stops_at_the_deadline_with_what_is_known() {
        let d = tmp("deadline");
        std::fs::create_dir_all(d.join("a")).unwrap();
        std::fs::write(d.join("a/f"), vec![1u8; 2 << 20]).unwrap();
        let options = |deadline| ScanOptions {
            cache: CacheMode::Off,
            deadline,
            ..ScanOptions::default()
        };
        let rep = scan(&scope(&d), &options(Some(Instant::now())), &GenericPlatform);
        assert!(rep.root.incomplete);
        let later = Instant::now() + std::time::Duration::from_secs(3600);
        let rep = scan(&scope(&d), &options(Some(later)), &GenericPlatform);
        assert!(!rep.root.incomplete);
        assert!(rep.root.bytes >= 2 << 20);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn listing_stops_at_the_deadline() {
        let soon = Instant::now() + Duration::from_millis(50);
        // A folder without an end.
        let (some, cut_short) = list(std::iter::repeat(0), Some(soon));
        assert!(cut_short && !some.is_empty());
        assert_eq!(list(0..3, None), (vec![0, 1, 2], false));
        let later = Instant::now() + Duration::from_secs(3600);
        assert_eq!(list(0..3, Some(later)), (vec![0, 1, 2], false));
    }

    #[test]
    fn waits_for_the_journal_half_of_the_time() {
        let now = Instant::now();
        let after = |s| now + Duration::from_secs(s);
        assert_eq!(journal_deadline(now, None), None);
        assert_eq!(journal_deadline(now, Some(after(60))), Some(after(30)));
        assert_eq!(journal_deadline(after(9), Some(now)), Some(after(9)));
    }

    /// A journal whose history does not come before the deadline.
    struct SlowJournal(Mutex<Vec<Option<Instant>>>);
    impl crate::platform::ChangeJournal for SlowJournal {
        fn token(&self, _: &Path) -> Option<String> {
            Some("t".into())
        }
        fn changes_since(&self, _: &Path, _: &str, deadline: Option<Instant>) -> Option<Changes> {
            self.0.lock().unwrap().push(deadline);
            let left = deadline.map(|d| d.saturating_duration_since(Instant::now()));
            std::thread::sleep(left.unwrap_or_default());
            None
        }
    }
    impl Platform for SlowJournal {
        fn name(&self) -> &'static str {
            "slow"
        }
        fn journal(&self) -> Option<&dyn crate::platform::ChangeJournal> {
            Some(self)
        }
    }

    #[test]
    fn a_slow_journal_leaves_time_for_the_scan() {
        let d = tmp("slow-journal");
        std::env::set_var("DISK_SWEEP_CACHE_DIR", test_cache());
        std::fs::write(d.join("f"), vec![1u8; 2 << 20]).unwrap();
        let slow = SlowJournal(Mutex::default());
        assert!(
            !scan(&scope(&d), &ScanOptions::default(), &slow)
                .root
                .incomplete
        );
        let deadline = Instant::now() + Duration::from_secs(4);
        let opts = ScanOptions {
            deadline: Some(deadline),
            ..ScanOptions::default()
        };
        let rep = scan(&scope(&d), &opts, &slow);
        assert_eq!(rep.cache.strategy, "mtime");
        assert!(!rep.root.incomplete && rep.root.bytes >= 2 << 20);
        let asked = slow.0.into_inner().unwrap();
        assert!(asked.len() == 1 && asked[0].unwrap() < deadline);
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// A journal that knows every change, but only tells without a deadline.
    #[derive(Default)]
    struct Journal {
        now: AtomicU64,
        changed: Mutex<Vec<(u64, PathBuf)>>,
    }
    impl crate::platform::ChangeJournal for Journal {
        fn token(&self, _: &Path) -> Option<String> {
            Some(self.now.load(Ordering::Relaxed).to_string())
        }
        fn changes_since(&self, _: &Path, t: &str, deadline: Option<Instant>) -> Option<Changes> {
            if let Some(d) = deadline {
                std::thread::sleep(d.saturating_duration_since(Instant::now()));
                return None;
            }
            let since: u64 = t.parse().unwrap();
            let changed = self.changed.lock().unwrap();
            let new = changed.iter().filter(|(at, _)| *at > since);
            Some(Changes {
                dirs: new.map(|(_, dir)| dir.clone()).collect(),
                ..Default::default()
            })
        }
    }
    impl Platform for Journal {
        fn name(&self) -> &'static str {
            "journal"
        }
        fn journal(&self) -> Option<&dyn crate::platform::ChangeJournal> {
            Some(self)
        }
    }

    #[test]
    fn a_change_missed_for_lack_of_time_is_found_later() {
        let d = tmp("missed");
        std::env::set_var("DISK_SWEEP_CACHE_DIR", test_cache());
        std::fs::write(d.join("f"), vec![1u8; 2 << 20]).unwrap();
        let journal = Journal::default();
        let all = ScanOptions::default();
        scan(&scope(&d), &all, &journal);
        let before = std::fs::read(index::index_path(&d, open_guard())).unwrap();

        // Grows in place, which the time of its directory does not show.
        std::fs::write(d.join("f"), vec![1u8; 8 << 20]).unwrap();
        journal.now.store(1, Ordering::Relaxed);
        journal.changed.lock().unwrap().push((1, d.clone()));
        let rushed = ScanOptions {
            deadline: Some(Instant::now() + Duration::from_secs(2)),
            ..ScanOptions::default()
        };
        let rep = scan(&scope(&d), &rushed, &journal);
        assert!(!rep.root.incomplete && rep.cache.strategy == "mtime");
        assert!(rep.root.bytes < 8 << 20);

        let rep_after = scan(&scope(&d), &all, &journal);
        assert_eq!(rep_after.cache.strategy, "journal");
        assert!(rep_after.root.bytes >= 8 << 20, "{:?}", rep_after.root);
        assert!(rep.cache.index_path.is_none());
        assert_ne!(
            std::fs::read(index::index_path(&d, open_guard())).unwrap(),
            before
        );
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn an_incomplete_scan_writes_no_index() {
        let d = tmp("no-index");
        std::env::set_var("DISK_SWEEP_CACHE_DIR", test_cache());
        std::fs::create_dir(d.join("a")).unwrap();
        std::fs::write(d.join("a/f"), vec![1u8; 2 << 20]).unwrap();
        let rushed = ScanOptions {
            deadline: Some(Instant::now()),
            ..ScanOptions::default()
        };
        let rep = scan(&scope(&d), &rushed, &GenericPlatform);
        assert!(rep.root.incomplete && rep.cache.index_path.is_none());
        assert!(index::load(&d, open_guard()).is_none());

        assert!(
            !scan(&scope(&d), &ScanOptions::default(), &GenericPlatform)
                .root
                .incomplete
        );
        let before = std::fs::read(index::index_path(&d, open_guard())).unwrap();
        assert!(scan(&scope(&d), &rushed, &GenericPlatform).root.incomplete);
        assert_eq!(
            std::fs::read(index::index_path(&d, open_guard())).unwrap(),
            before
        );
    }

    #[test]
    fn only_our_own_removals_leave_directory_times_as_they_were() {
        let d = tmp("own-removals");
        for f in ["a", "b", "c"] {
            std::fs::write(d.join(f), "").unwrap();
        }
        let wait = || std::thread::sleep(std::time::Duration::from_millis(20));
        let mut ours = Removals::default();
        let time = |ours: &Removals| measure_since(&scope(&d), Some(ours)).dirs_modified_ns;
        let before = time(&ours);
        for f in ["a", "b"] {
            wait();
            ours.removing_from(&d, || std::fs::remove_file(d.join(f)))
                .unwrap();
            assert_eq!(time(&ours), before);
            assert_ne!(measure(&scope(&d)).dirs_modified_ns, before);
        }
        // Someone else, afterwards. A removal of our own does not hide that either.
        wait();
        std::fs::write(d.join("new"), "").unwrap();
        let changed = time(&ours);
        assert!(changed > before);
        wait();
        ours.removing_from(&d, || std::fs::remove_file(d.join("c")))
            .unwrap();
        assert_eq!(time(&ours), changed);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn measure_finds_the_newest_file_times() {
        let d = tmp("times");
        std::fs::create_dir_all(d.join("a/b")).unwrap();
        assert_eq!(measure(&scope(&d)).last_used, None);
        let f = std::fs::File::create(d.join("a/b/f")).unwrap();
        let old = SystemTime::now() - std::time::Duration::from_secs(90 * 86400 + 60);
        f.set_modified(old).unwrap();
        let m = measure(&scope(&d));
        assert_eq!(m.last_modified.map(days_since), Some(90));
        // Creating the file is a use, whatever its modification time says.
        assert_eq!(m.last_used.map(days_since), Some(0));
        assert_eq!(days_since(i64::MAX), 0);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn mtime_cache_matches_fresh_and_sees_new_files() {
        let d = tmp("mtime");
        std::env::set_var("DISK_SWEEP_CACHE_DIR", test_cache());
        let data = d.join("data");
        std::fs::create_dir_all(data.join("a/b")).unwrap();
        std::fs::write(data.join("a/b/f1"), vec![1u8; 2 << 20]).unwrap();
        std::fs::write(data.join("a/f2"), vec![1u8; 1 << 20]).unwrap();

        let opts = ScanOptions::default();
        let first = scan(&scope(&data), &opts, &GenericPlatform);
        assert_eq!(first.cache.strategy, "fresh");
        let second = scan(&scope(&data), &opts, &GenericPlatform);
        assert_eq!(second.cache.strategy, "mtime");
        assert_eq!(first.root.bytes, second.root.bytes);
        assert!(second.cache.reused_dirs > 0);

        std::fs::write(data.join("a/b/f3"), vec![1u8; 3 << 20]).unwrap();
        let third = scan(&scope(&data), &opts, &GenericPlatform);
        let fresh = scan(
            &scope(&data),
            &ScanOptions {
                cache: CacheMode::Off,
                ..ScanOptions::default()
            },
            &GenericPlatform,
        );
        assert_eq!(third.root.bytes, fresh.root.bytes);

        // Running out of time must not leave wrong totals in the index.
        let rushed = ScanOptions {
            deadline: Some(Instant::now()),
            ..ScanOptions::default()
        };
        assert!(
            scan(&scope(&data), &rushed, &GenericPlatform)
                .root
                .incomplete
        );
        let fourth = scan(&scope(&data), &opts, &GenericPlatform);
        assert!(!fourth.root.incomplete);
        assert_eq!(fourth.root.bytes, fresh.root.bytes);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
