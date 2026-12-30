use crate::guard::{classify, Os, INCLUDE_FLAG};
use crate::model::{DenyReason, Snapshot, VolumeInfo};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

/// Running apps and processes, matched against `blocked_by_apps` / `blocked_by_process` in rules.
#[derive(Debug, Default, Clone)]
pub struct Running {
    /// App identifiers such as bundle IDs.
    pub app_ids: BTreeSet<String>,
    /// Executable paths.
    pub processes: Vec<String>,
}

impl Running {
    pub fn matches(&self, app_ids: &[String], process_hints: &[String]) -> Vec<String> {
        let mut hit = Vec::new();
        for id in app_ids {
            if self.app_ids.contains(id) {
                hit.push(id.clone());
            }
        }
        for hint in process_hints {
            if self.processes.iter().any(|p| p.contains(hint.as_str())) {
                hit.push(hint.clone());
            }
        }
        hit.sort();
        hit.dedup();
        hit
    }
}

/// Directories reported as changed by a change journal since a token.
#[derive(Debug, Default, Clone)]
pub struct Changes {
    /// Directories whose direct entries changed.
    pub dirs: BTreeSet<PathBuf>,
    /// Directories whose whole subtree must be rescanned (journal dropped events).
    pub recursive: BTreeSet<PathBuf>,
}

/// A filesystem change journal (FSEvents on macOS). Lets a rescan skip untouched subtrees.
pub trait ChangeJournal: Send + Sync {
    /// Opaque position to store with an index.
    fn token(&self, root: &Path) -> Option<String>;
    /// Changes under `root` since `token`, or None if the history is unavailable, also if it
    /// cannot be had before `deadline`.
    fn changes_since(&self, root: &Path, token: &str, deadline: Option<Instant>)
        -> Option<Changes>;
}

/// Per-OS hooks. `GenericPlatform` is the portable default; macOS lives in the `sweep-macos` crate.
pub trait Platform: Send + Sync {
    fn name(&self) -> &'static str;

    /// Whose rules on protected locations apply. Tests set it to try those of macOS elsewhere.
    fn os(&self) -> Os {
        Os::current()
    }

    /// The home of the user who runs this.
    fn home(&self) -> PathBuf {
        current_home()
    }

    /// Roots of the volume(s) holding user data (on macOS: /System/Volumes/Data).
    fn data_roots(&self) -> Vec<PathBuf> {
        vec![PathBuf::from("/")]
    }

    fn volume(&self, path: &Path) -> Option<VolumeInfo> {
        statvfs_volume(path)
    }

    fn journal(&self) -> Option<&dyn ChangeJournal> {
        None
    }

    fn snapshots(&self) -> Vec<Snapshot> {
        Vec::new()
    }

    fn running(&self) -> Running {
        Running {
            app_ids: BTreeSet::new(),
            processes: ps_processes(),
        }
    }

    /// User home directories on this machine.
    fn user_homes(&self) -> Vec<PathBuf> {
        list_dirs(Path::new("/home"))
    }

    /// What a command that names `path` needs in addition, with a space before it.
    fn include_flag(&self, path: &Path) -> &'static str {
        if classify(path, &self.home(), self.os()).is_some() {
            INCLUDE_FLAG
        } else {
            ""
        }
    }

    /// Explanation for an unreadable path, plus a command the human can run themselves.
    fn deny_hint(&self, path: &Path, reason: DenyReason) -> (String, Option<String>) {
        match reason {
            DenyReason::Permission => (
                "Blocked by Unix permissions. A human can measure it with sudo.".into(),
                Some(format!(
                    "sudo disk-sweep scan {} --depth 2{} > disk-sweep-scan.json",
                    shell_quote(path),
                    self.include_flag(path)
                )),
            ),
            DenyReason::Privacy => ("Blocked by OS privacy protection.".into(), None),
            DenyReason::Other => ("Read failed.".into(), None),
            DenyReason::Protected => (crate::guard::HOW_TO_INCLUDE.into(), None),
        }
    }
}

pub struct GenericPlatform;
impl Platform for GenericPlatform {
    fn name(&self) -> &'static str {
        "generic"
    }
}

#[allow(clippy::unnecessary_cast)] // field widths differ between platforms
pub fn statvfs_volume(path: &Path) -> Option<VolumeInfo> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
        return None;
    }
    let frsize = s.f_frsize as u64;
    let total = s.f_blocks as u64 * frsize;
    let free = s.f_bavail as u64 * frsize;
    Some(VolumeInfo {
        mount: path.to_path_buf(),
        total_bytes: total,
        free_bytes: free,
        available_important_bytes: None,
        used_bytes: total.saturating_sub(s.f_bfree as u64 * frsize),
    })
}

/// Find an executable on PATH. `fallbacks` are OS-provided locations used only when PATH
/// does not contain it (e.g. GUI-launched MCP servers with a minimal PATH).
pub fn find_program(name: &str, fallbacks: &[&str]) -> Option<PathBuf> {
    let on_path = std::env::var_os("PATH").and_then(|path| {
        std::env::split_paths(&path)
            .map(|d| d.join(name))
            .find(|p| p.is_file())
    });
    on_path.or_else(|| fallbacks.iter().map(PathBuf::from).find(|p| p.is_file()))
}

/// Resolved executable paths of the running processes that this user may inspect.
pub fn running_executables() -> Vec<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::ffi::OsStringExt;
        let count = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
        // Leave room for processes started in between.
        let mut pids = vec![0 as libc::pid_t; count.max(0) as usize + 256];
        let bytes = std::mem::size_of_val(pids.as_slice()) as libc::c_int;
        let count = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), bytes) };
        pids.truncate(count.max(0) as usize);
        pids.into_iter()
            .filter_map(|pid| {
                let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
                let len =
                    unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
                buf.truncate(len.max(0) as usize);
                (!buf.is_empty()).then(|| std::ffi::OsString::from_vec(buf).into())
            })
            .collect()
    }
    #[cfg(not(target_os = "macos"))]
    {
        list_dirs(Path::new("/proc"))
            .iter()
            .filter_map(|p| std::fs::read_link(p.join("exe")).ok())
            .collect()
    }
}

pub fn ps_processes() -> Vec<String> {
    let Some(ps) = find_program("ps", &["/bin/ps", "/usr/bin/ps"]) else {
        return Vec::new();
    };
    Command::new(ps)
        .args(["-axo", "comm="])
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .map(|l| l.trim().to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// Subdirectories by name. Only for system folders with a fixed path, such as `/proc`.
#[allow(clippy::disallowed_methods)]
pub fn list_dirs(p: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(p)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
                .map(|e| e.path())
                .filter(|p| {
                    !p.file_name()
                        .map(|n| n.to_string_lossy().starts_with('.'))
                        .unwrap_or(true)
                })
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

pub fn shell_quote(p: &Path) -> String {
    let s = p.to_string_lossy();
    if s.chars()
        .all(|c| c.is_ascii_alphanumeric() || "/._-".contains(c))
    {
        s.into_owned()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

pub fn current_home() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
}

pub fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}
