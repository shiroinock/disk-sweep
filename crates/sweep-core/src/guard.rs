//! Locations that macOS guards with a permission dialog, and the only way past them.
//!
//! Opening such a folder makes macOS ask the person at the machine. The permission then goes to
//! the app that runs disk-sweep (a terminal, an editor), and so to everything else that app
//! starts, AI agents included. So by default disk-sweep stops at the name: it neither opens nor
//! lists them, and says what it left out.
//!
//! [`classify`] decides from the text of a path alone. Everything that opens folders takes a
//! [`Scope`], which only [`Guard::enter`] makes, or goes through the guard; `clippy.toml`
//! forbids the functions that would open one directly.
//!
//! Apple publishes no complete list. This one was gathered from what is known up to macOS 27.3;
//! what is unclear is on it. Take something off only with proof that it never asks.

// The one place that may call what `clippy.toml` forbids, after checking.
#![allow(clippy::disallowed_methods)]

use serde::Serialize;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, OnceLock};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    MacOs,
    Other,
}

impl Os {
    pub fn current() -> Self {
        if cfg!(target_os = "macos") {
            Os::MacOs
        } else {
            Os::Other
        }
    }
}

/// How macOS guards a location.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// "... would like to access files in your ... folder."
    Folder,
    /// Photos, or media and Apple Music.
    Media,
    /// "... would like to access data from other apps." Refused without asking since macOS 27.
    OtherApps,
    /// Needs Full Disk Access; macOS 27.3 can ask for single folders.
    Personal,
    /// Removable and network disks, and backups.
    Disk,
    OtherUser,
    /// The path does not show what it leads to.
    Unclear,
}

impl Why {
    pub fn text(self) -> &'static str {
        match self {
            Why::Folder => "macOS asks before an app reads this folder",
            Why::Media => "macOS asks before an app reads photo and media libraries",
            Why::OtherApps => "macOS asks before an app reads the data of other apps, or refuses",
            Why::Personal => "macOS keeps personal data for apps with Full Disk Access, or asks",
            Why::Disk => "macOS asks before an app reads removable disks, network disks or backups",
            Why::OtherUser => "it belongs to another user",
            Why::Unclear => "the path does not show which location it leads to",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    pub what: &'static str,
    pub why: Why,
}

/// Below a home folder: what it is, how it is guarded, and where.
const IN_HOME: &[(&str, Why, &[&str])] = &[
    ("Desktop", Why::Folder, &["Desktop"]),
    ("Documents", Why::Folder, &["Documents"]),
    ("Downloads", Why::Folder, &["Downloads"]),
    (
        "iCloud Drive",
        Why::Folder,
        &[
            "Library/Mobile Documents",
            "Library/Application Support/CloudDocs",
        ],
    ),
    (
        "cloud storage",
        Why::Folder,
        &[
            "Library/CloudStorage",
            "Library/Application Support/FileProvider",
        ],
    ),
    // Whole folders: it is unclear whether listing them asks before the library inside does.
    ("music library", Why::Media, &["Music"]),
    ("film and TV library", Why::Media, &["Movies"]),
    (
        "photo library",
        Why::Media,
        &["Pictures/Photo Booth Library", "Library/Photos"],
    ),
    (
        "data of other apps",
        Why::OtherApps,
        &[
            "Library/Containers",
            "Library/Group Containers",
            "Library/Daemon Containers",
            "Library/Application Scripts",
            // macOS 27 guards these like containers. `Google` also holds the other Chrome
            // channels and the files of Google Drive.
            "Library/Application Support/Google",
            "Library/Application Support/BraveSoftware",
            "Library/Application Support/Microsoft Edge",
            "Library/Application Support/Microsoft Edge Beta",
            "Library/Application Support/Microsoft Edge Dev",
            "Library/Application Support/Microsoft Edge Canary",
            "Library/Application Support/Firefox",
            "Library/Application Support/Mozilla",
            "Library/Application Support/discord",
            "Library/Application Support/Ledger Live",
            "Library/Application Support/Exodus",
            "Library/Application Support/Wasabi",
            "Library/Application Support/WalletWasabi",
            ".walletwasabi",
            // Not known to be guarded, but the same kind of data.
            "Library/Application Support/Arc",
            "Library/Application Support/Chromium",
            "Library/Application Support/Vivaldi",
            "Library/Application Support/com.operasoftware.Opera",
            "Library/Application Support/com.operasoftware.OperaGX",
        ],
    ),
    (
        "contacts",
        Why::Personal,
        &["Library/Application Support/AddressBook"],
    ),
    (
        "call history",
        Why::Personal,
        &[
            "Library/Application Support/CallHistoryDB",
            "Library/Application Support/CallHistoryTransactions",
            "Library/Application Support/FaceTime",
        ],
    ),
    (
        "privacy permissions (TCC)",
        Why::Personal,
        &["Library/Application Support/com.apple.TCC"],
    ),
    (
        "iPhone and iPad backups",
        Why::Personal,
        &["Library/Application Support/MobileSync"],
    ),
    ("calendars", Why::Personal, &["Library/Calendars"]),
    ("reminders", Why::Personal, &["Library/Reminders"]),
    ("mail", Why::Personal, &["Library/Mail"]),
    ("messages", Why::Personal, &["Library/Messages"]),
    (
        "Safari",
        Why::Personal,
        &[
            "Library/Safari",
            "Library/SafariSafeBrowsing",
            "Library/Cookies",
            "Library/Caches/com.apple.Safari",
        ],
    ),
    (
        "Home data",
        Why::Personal,
        &[
            "Library/HomeKit",
            "Library/Caches/com.apple.HomeKit",
            "Library/Caches/com.apple.homed",
        ],
    ),
    (
        "health data",
        Why::Personal,
        &["Library/Health", "Library/HealthKit"],
    ),
    (
        "watch data",
        Why::Personal,
        &["Library/DeviceRegistry", "Library/NanoPreferencesSync"],
    ),
    (
        "personal data of macOS",
        Why::Personal,
        &[
            "Library/Accounts",
            "Library/AppleMediaServices",
            "Library/Assistant",
            "Library/Autosave Information",
            "Library/Biome",
            "Library/ContainerManager",
            "Library/CoreFollowUp",
            "Library/DoNotDisturb",
            "Library/DuetExpertCenter",
            "Library/IdentityServices",
            "Library/IntelligencePlatform",
            "Library/Intents",
            "Library/Metadata/CoreSpotlight",
            "Library/PersonalizationPortrait",
            "Library/Sharing",
            "Library/Shortcuts",
            "Library/StatusKit",
            "Library/Suggestions",
            "Library/Trial",
            "Library/UnifiedAssetFramework",
            "Library/Weather",
            "Library/com.apple.aiml.instrumentation",
            "Library/com.apple.bluetooth.services.cloud",
            "Library/com.apple.internal.ck",
            "Library/Application Support/DifferentialPrivacy",
            "Library/Application Support/Knowledge",
            "Library/Application Support/com.apple.avfoundation",
            "Library/Application Support/com.apple.sharedfilelist",
            "Library/Caches/CloudKit",
            "Library/Caches/FamilyCircle",
            "Library/Caches/com.apple.ap.adprivacyd",
            "Library/Caches/com.apple.containermanagerd",
            "Library/Caches/com.apple.findmy.fmfcore",
            "Library/Caches/com.apple.findmy.fmipcore",
        ],
    ),
    ("Trash", Why::Personal, &[".Trash"]),
];

/// From the root of the file system.
const AT_ROOT: &[(&str, Why, &[&str])] = &[
    ("removable and network disks", Why::Disk, &["Volumes"]),
    // Filled in by the automounter.
    ("network disks", Why::Disk, &["Network", "net", "home"]),
    (
        "Time Machine backups",
        Why::Disk,
        &[".MobileBackups", ".timemachine"],
    ),
    (
        "privacy permissions (TCC)",
        Why::Personal,
        &["Library/Application Support/com.apple.TCC"],
    ),
    // Other ways to write any path, one of them by number.
    (
        "special path",
        Why::Unclear,
        &[".vol", ".nofollow", ".resolve"],
    ),
    ("home of another user", Why::OtherUser, &["var/root"]),
];

/// Packages, wherever they are, by the end of their name.
const BY_NAME: &[(&str, Why, &[&str])] = &[
    (
        "photo library",
        Why::Media,
        &[
            ".photoslibrary",
            ".photolibrary",
            ".migratedphotolibrary",
            ".aplibrary",
        ],
    ),
    ("music library", Why::Media, &[".musiclibrary"]),
    ("film and TV library", Why::Media, &[".tvlibrary"]),
    (
        "Time Machine backups",
        Why::Disk,
        &["backups.backupdb", ".backupbundle"],
    ),
];

const OTHER_USER: Place = Place {
    what: "home of another user",
    why: Why::OtherUser,
};
/// Such as `/Users/.localized`, which every Mac has. Not opened, but not worth a report either.
const BESIDE_HOMES: Place = Place {
    what: "hidden entry beside the homes",
    why: Why::OtherUser,
};
const NETWORK_DISK: Place = Place {
    what: "network disk",
    why: Why::Disk,
};
/// Nothing can open such a path, so this is not about a protected location.
pub(crate) const TOO_MANY_LINKS: Place = Place {
    what: "chain of links",
    why: Why::Unclear,
};

/// The disk ignores case. Upper case first also catches letters such as `ſ`, which the disk
/// takes for an `s`.
fn fold(name: &str) -> String {
    if name.is_ascii() {
        name.to_ascii_lowercase()
    } else {
        name.to_uppercase().to_lowercase()
    }
}

/// The names in a path as macOS would see them: without `.` and `..`, and without the prefixes
/// under which it shows the same folders again.
fn names(path: &Path) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for c in path.components() {
        match c {
            Component::Normal(n) => v.push(fold(&n.to_string_lossy())),
            Component::ParentDir => {
                v.pop();
            }
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
        }
    }
    let starts = |v: &[String], with: &[&str]| v.iter().take(with.len()).eq(with.iter());
    while starts(&v, &["system", "volumes", "data"]) {
        v.drain(..3);
    }
    if ["var", "tmp", "etc"]
        .iter()
        .any(|d| starts(&v, &["private", d]))
    {
        v.remove(0);
    }
    v
}

/// Whether `path` is `dir` or below it, going by the text.
pub(crate) fn is_below(path: &Path, dir: &Path) -> bool {
    names(path).starts_with(&names(dir))
}

type Table = Vec<(Vec<String>, Place)>;

fn table(cell: &'static OnceLock<Table>, src: &[(&'static str, Why, &[&str])]) -> &'static Table {
    cell.get_or_init(|| {
        src.iter()
            .flat_map(|(what, why, paths)| {
                let place = Place { what, why: *why };
                paths.iter().map(move |p| (names(Path::new(p)), place))
            })
            .collect()
    })
}

fn in_home() -> &'static Table {
    static T: OnceLock<Table> = OnceLock::new();
    table(&T, IN_HOME)
}

fn at_root() -> &'static Table {
    static T: OnceLock<Table> = OnceLock::new();
    table(&T, AT_ROOT)
}

fn find(table: &Table, names: &[String]) -> Option<Place> {
    let hit = table.iter().find(|(p, _)| names.starts_with(p));
    hit.map(|(_, place)| *place)
}

/// `own`: the user's home, however it is written. `more`: further folders laid out like one.
fn place_of(path: &[String], own: &[Vec<String>], more: &[Vec<String>]) -> Option<Place> {
    if let Some(p) = find(at_root(), path) {
        // Root's home is not someone else's to root.
        let is_ours = |h: &Vec<String>| !h.is_empty() && path.starts_with(h);
        if p.why != Why::OtherUser || !own.iter().any(is_ours) {
            return Some(p);
        }
    }
    for name in path {
        for (what, why, ends) in BY_NAME {
            if ends.iter().any(|e| name.ends_with(e)) {
                return Some(Place { what, why: *why });
            }
        }
    }
    for home in own.iter().chain(more) {
        if let Some(rest) = path.strip_prefix(home.as_slice()) {
            if let Some(p) = find(in_home(), rest) {
                return Some(p);
            }
        }
    }
    if let [users, user, rest @ ..] = path {
        if users == "users" && user != "shared" {
            // Also right when `HOME` is a folder inside the real home.
            if !own.iter().any(|h| h.starts_with(&path[..2])) {
                return Some(if user.starts_with('.') {
                    BESIDE_HOMES
                } else {
                    OTHER_USER
                });
            }
            return find(in_home(), rest);
        }
    }
    None
}

/// Whether opening `path` could make macOS ask, or read what it keeps from other apps. Looks at
/// nothing but its arguments, so it cannot know about links; [`Guard::enter`] does.
pub fn classify(path: &Path, home: &Path, os: Os) -> Option<Place> {
    match os {
        Os::MacOs => place_of(&names(path), &[names(home)], &[]),
        Os::Other => None,
    }
}

/// A location that was left alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blocked {
    /// Where it stopped. This is the location itself when a link led there.
    pub path: PathBuf,
    pub place: Place,
}

/// To append to a command that is refused without it.
pub const INCLUDE_FLAG: &str = " --include-protected";

/// What `--include-protected` does, for everyone who may turn it on.
pub const HOW_TO_INCLUDE: &str = "To measure it anyway, a human can add --include-protected (MCP: include_protected). macOS may then show permission dialogs, and whatever is allowed is allowed for the app that runs disk-sweep, such as the terminal, and so for everything else started from it, AI agents included.";

impl fmt::Display for Blocked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "not touched: {} ({}): {}. {HOW_TO_INCLUDE}",
            self.path.display(),
            self.place.what,
            self.place.why.text()
        )
    }
}

impl std::error::Error for Blocked {}

/// One entry of what was left out, as reported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NotMeasured {
    pub path: PathBuf,
    pub what: &'static str,
    pub why: &'static str,
    /// The rule that would have looked there. Whether there is anything is not known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
}

/// Decides for one run where it may look, and keeps track of what was left out.
pub struct Guard {
    os: Os,
    include: bool,
    home: PathBuf,
    own: Vec<Vec<String>>,
    more: Vec<Vec<String>>,
    left_out: Mutex<BTreeMap<PathBuf, NotMeasured>>,
    /// Checkouts that git may be started in.
    pub(crate) git: Mutex<HashMap<PathBuf, bool>>,
}

impl Guard {
    /// `more`: other folders to treat as homes, such as those given with `--home`.
    /// `include`: the human asked for the protected locations too.
    pub fn new(os: Os, home: &Path, more: &[PathBuf], include: bool) -> Self {
        let mut own = vec![names(home)];
        let mut others: Vec<_> = more.iter().map(|h| names(h)).collect();
        if os == Os::MacOs && !include {
            // Both may be written by way of links. Being another user's is judged later.
            let real = |p: &Path, own: &[Vec<String>]| {
                let place =
                    |n: &[String]| place_of(n, own, &[]).filter(|p| p.why != Why::OtherUser);
                resolve(p, &place).ok().map(|r| names(&r))
            };
            let known = own.clone();
            own.extend(real(home, &known));
            others.extend(more.iter().filter_map(|h| real(h, &known)));
        }
        Self {
            os,
            include,
            home: home.to_path_buf(),
            own,
            more: others,
            left_out: Mutex::default(),
            git: Mutex::default(),
        }
    }

    /// Whether anything is off limits.
    pub fn active(&self) -> bool {
        self.os == Os::MacOs && !self.include
    }

    pub fn os(&self) -> Os {
        self.os
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    /// What `path` is, going by its text, also when protected locations are included.
    pub fn place(&self, path: &Path) -> Option<Place> {
        match self.os {
            Os::MacOs => place_of(&names(path), &self.own, &self.more),
            Os::Other => None,
        }
    }

    /// Follows the links in `path`, looking at each name only after it is known to be allowed.
    fn real(&self, path: &Path) -> Result<PathBuf, Blocked> {
        let place = |n: &[String]| place_of(n, &self.own, &self.more);
        let real = resolve(path, &place)?;
        if on_network(&real) {
            let place = NETWORK_DISK;
            return Err(Blocked { path: real, place });
        }
        Ok(real)
    }

    /// Like [`Guard::enter`], for callers that report what was left out themselves.
    pub fn try_enter(&self, path: &Path) -> Result<Scope<'_>, Blocked> {
        let real = if self.active() {
            self.real(path)?
        } else {
            path.to_path_buf()
        };
        Ok(Scope {
            guard: self,
            path: path.to_path_buf(),
            dev: self.active().then(|| device(&real)).flatten(),
            real,
        })
    }

    /// Permission to look at `path` and what is below it, except for protected locations there.
    pub fn enter(&self, path: &Path) -> Result<Scope<'_>, Blocked> {
        self.try_enter(path)
            .inspect_err(|b| self.leave_out(&b.path, b.place, None))
    }

    pub fn leave_out(&self, path: &Path, place: Place, rule: Option<&str>) {
        if place == BESIDE_HOMES {
            return;
        }
        let mut all = self.left_out.lock().unwrap();
        all.entry(path.to_path_buf())
            .or_insert_with(|| NotMeasured {
                path: path.to_path_buf(),
                what: place.what,
                why: place.why.text(),
                rule: rule.map(Into::into),
            });
    }

    /// Everything left out so far, by path.
    pub fn left_out(&self) -> Vec<NotMeasured> {
        self.left_out.lock().unwrap().values().cloned().collect()
    }

    /// Whether a protected location with a fixed place is below `dir`, or is `dir`.
    pub(crate) fn has_places_below(&self, dir: &Path) -> bool {
        if !self.active() {
            return false;
        }
        let dir = names(dir);
        let below = |base: &[String], table: &Table| {
            table.iter().any(|(p, _)| {
                let all: Vec<&String> = base.iter().chain(p).collect();
                all.len() >= dir.len() && all.iter().zip(&dir).all(|(a, b)| *a == b)
            })
        };
        // Homes of others are below `/Users`.
        ["users"].iter().take(dir.len()).eq(dir.iter())
            || below(&[], at_root())
            || self
                .own
                .iter()
                .chain(&self.more)
                .any(|h| below(h, in_home()))
            || matches!(&dir[..], [u, _] if u == "users")
    }

    /// Whether `path` is in the folder `rest` of the user's home, however that is written.
    pub(crate) fn is_in_home(&self, path: &Path, rest: &Path) -> bool {
        let (path, rest) = (names(path), names(rest));
        let below = |h: &Vec<String>| path.strip_prefix(h.as_slice());
        self.own
            .iter()
            .filter_map(below)
            .any(|p| p.starts_with(&rest))
    }

    /// Distinguishes scans that leave out different things. Empty if nothing is.
    pub(crate) fn key(&self) -> String {
        if self.active() {
            let tables = (in_home(), at_root(), BY_NAME);
            format!("{tables:?}{:?}{:?}", self.own, self.more)
        } else {
            String::new()
        }
    }

    pub fn canonicalize(&self, path: &Path) -> std::io::Result<PathBuf> {
        self.enter(path).map_err(std::io::Error::other)?;
        path.canonicalize()
    }

    pub fn read(&self, path: &Path) -> std::io::Result<Vec<u8>> {
        self.enter(path).map_err(std::io::Error::other)?;
        std::fs::read(path)
    }

    pub fn read_to_string(&self, path: &Path) -> std::io::Result<String> {
        self.enter(path).map_err(std::io::Error::other)?;
        std::fs::read_to_string(path)
    }

    pub fn open(&self, path: &Path) -> std::io::Result<std::fs::File> {
        self.enter(path).map_err(std::io::Error::other)?;
        std::fs::File::open(path)
    }

    /// `path.exists()`, without looking into a protected location on the way or at the end.
    pub fn exists(&self, path: &Path) -> bool {
        (!self.active() || self.enter(path).is_ok()) && path.exists()
    }

    /// The same rules for the same homes, with protected locations off limits.
    pub fn strict(&self, more: &[PathBuf]) -> Guard {
        Guard::new(self.os, &self.home, more, false)
    }

    /// The same without anything off limits.
    pub fn including(&self) -> Guard {
        Guard::new(self.os, &self.home, &[], true)
    }
}

/// A folder that may be opened, by the name the caller uses for it.
pub struct Scope<'a> {
    guard: &'a Guard,
    path: PathBuf,
    /// Where it really is.
    real: PathBuf,
    dev: Option<u64>,
}

impl<'a> Scope<'a> {
    pub fn guard(&self) -> &'a Guard {
        self.guard
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether `path`, reached from here without following links, is off limits.
    pub fn blocked(&self, path: &Path) -> Option<Place> {
        if !self.guard.active() {
            return None;
        }
        match path.strip_prefix(&self.path) {
            Ok(rest) => self.guard.place(&self.real.join(rest)),
            Err(_) => self.guard.try_enter(path).err().map(|b| b.place),
        }
    }

    /// [`Guard::exists`] for `name` in a folder reached from here without following links.
    /// Follows the whole path only if there is a link in `name`.
    pub fn exists(&self, dir: &Path, name: &str) -> bool {
        let path = dir.join(name);
        if !self.guard.active() {
            return path.exists();
        }
        if self.blocked(dir).is_some() {
            return false;
        }
        let mut at = dir.to_path_buf();
        for part in Path::new(name).components() {
            at.push(part);
            if self.blocked(&at).is_some() {
                return false;
            }
            match std::fs::symlink_metadata(&at) {
                Ok(m) if m.is_symlink() => return self.guard.exists(&path),
                Ok(_) => {}
                Err(_) => return false,
            }
        }
        true
    }

    /// Lists a folder reached from here without following links.
    pub fn read_dir(&self, dir: &Path) -> std::io::Result<std::fs::ReadDir> {
        let mut place = self.blocked(dir);
        if place.is_none() && self.guard.active() {
            let elsewhere = device(dir) != self.dev;
            place = (elsewhere && on_network(dir)).then_some(NETWORK_DISK);
        }
        if let Some(place) = place {
            self.guard.leave_out(dir, place, None);
            let path = dir.to_path_buf();
            return Err(std::io::Error::other(Blocked { path, place }));
        }
        std::fs::read_dir(dir)
    }

    /// Removes the file or folder this was made for. Only for `plan::apply`.
    pub(crate) fn remove(&self, path: &Path) -> std::io::Result<()> {
        if let Some(place) = self.blocked(path) {
            let path = path.to_path_buf();
            return Err(std::io::Error::other(Blocked { path, place }));
        }
        if std::fs::symlink_metadata(path)?.is_dir() {
            std::fs::remove_dir_all(path)
        } else {
            std::fs::remove_file(path)
        }
    }
}

fn device(path: &Path) -> Option<u64> {
    std::fs::symlink_metadata(path).ok().map(|m| m.dev())
}

/// What `ask` says about `path`, or about the closest folder above that it can tell something
/// about: a file that is yet to be written ends up on the disk of its folder.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn closest(path: &Path, ask: impl FnMut(&Path) -> Option<bool>) -> bool {
    path.ancestors().find_map(ask).unwrap_or(false)
}

/// Network disks can be mounted outside `/Volumes` too. Asks about the mount, not the folder.
#[cfg(target_os = "macos")]
fn on_network(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    closest(path, |p| {
        let c = std::ffi::CString::new(p.as_os_str().as_bytes()).ok()?;
        let mut s: libc::statfs = unsafe { std::mem::zeroed() };
        let known = unsafe { libc::statfs(c.as_ptr(), &mut s) } == 0;
        known.then_some(s.f_flags & libc::MNT_LOCAL as u32 == 0)
    })
}

#[cfg(not(target_os = "macos"))]
fn on_network(_: &Path) -> bool {
    false
}

/// The real path, as far as it exists. `place` is asked about every name before it is looked
/// at, so a link into a protected location is noticed at its door.
fn resolve(path: &Path, place: &dyn Fn(&[String]) -> Option<Place>) -> Result<PathBuf, Blocked> {
    let whole = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut todo: VecDeque<PathBuf> = whole.components().map(|c| c.as_os_str().into()).collect();
    let mut at = PathBuf::from("/");
    let mut links = 0;
    while let Some(next) = todo.pop_front() {
        match next.components().next() {
            Some(Component::RootDir) => at = PathBuf::from("/"),
            Some(Component::ParentDir) => {
                at.pop();
            }
            Some(Component::Normal(_)) => {
                at.push(&next);
                if let Some(place) = place(&names(&at)) {
                    return Err(Blocked { path: at, place });
                }
                if let Ok(target) = std::fs::read_link(&at) {
                    links += 1;
                    if links > 40 {
                        let place = TOO_MANY_LINKS;
                        return Err(Blocked { path: at, place });
                    }
                    at.pop();
                    for c in target.components().rev() {
                        todo.push_front(c.as_os_str().into());
                    }
                }
            }
            _ => {}
        }
    }
    Ok(at)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    /// Lets everything through, as on Linux.
    pub(crate) fn open_guard() -> &'static Guard {
        static G: OnceLock<Guard> = OnceLock::new();
        G.get_or_init(|| Guard::new(Os::Other, Path::new("/"), &[], false))
    }

    pub(crate) fn scope(path: &Path) -> Scope<'static> {
        open_guard().enter(path).unwrap()
    }

    const HOME: &str = "/Users/me";

    fn what(path: &str) -> Option<&'static str> {
        classify(Path::new(path), Path::new(HOME), Os::MacOs).map(|p| p.what)
    }

    #[test]
    fn protected_locations_however_they_are_written() {
        for (path, expected) in [
            ("/Users/me/Desktop", "Desktop"),
            ("/Users/me/Documents", "Documents"),
            ("/Users/me/Downloads/a/b", "Downloads"),
            ("/Users/me/Library/Mobile Documents", "iCloud Drive"),
            ("/Users/me/Library/CloudStorage/X", "cloud storage"),
            ("/Users/me/Pictures/P.photoslibrary", "photo library"),
            ("/tmp/Old.photoslibrary/database", "photo library"),
            ("/Users/me/Music/Music", "music library"),
            ("/Users/me/x/L.musiclibrary", "music library"),
            ("/Users/me/Library/Containers", "data of other apps"),
            ("/Users/me/Library/Group Containers/g", "data of other apps"),
            (
                "/Users/me/Library/Application Support/Google/Chrome",
                "data of other apps",
            ),
            (
                "/Users/me/Library/Application Support/AddressBook",
                "contacts",
            ),
            (
                "/Users/me/Library/Application Support/CallHistoryDB",
                "call history",
            ),
            (
                "/Users/me/Library/Application Support/com.apple.TCC/TCC.db",
                "privacy permissions (TCC)",
            ),
            (
                "/Library/Application Support/com.apple.TCC",
                "privacy permissions (TCC)",
            ),
            ("/Users/me/Library/Calendars", "calendars"),
            ("/Users/me/Library/Reminders", "reminders"),
            ("/Users/me/Library/Mail/V10", "mail"),
            ("/Users/me/Library/Messages", "messages"),
            ("/Users/me/Library/Safari", "Safari"),
            ("/Users/me/Library/HomeKit", "Home data"),
            ("/Users/me/Library/Health", "health data"),
            ("/Users/me/Library/DeviceRegistry", "watch data"),
            ("/Users/me/.Trash", "Trash"),
            ("/Volumes", "removable and network disks"),
            ("/Volumes/USB/x", "removable and network disks"),
            ("/net/host", "network disks"),
            ("/x/Backups.backupdb", "Time Machine backups"),
            ("/Users/you", "home of another user"),
            ("/Users/you/code", "home of another user"),
            ("/var/root/x", "home of another user"),
            // The same, written differently.
            ("/users/ME/documents", "Documents"),
            ("/Users/me/DOCUMENTS/x", "Documents"),
            ("/Users/me/Document\u{17f}", "Documents"),
            ("/Users/me/./Documents/", "Documents"),
            ("//Users//me//Documents", "Documents"),
            ("/Users/me/code/../Documents", "Documents"),
            ("/Users/you/../me/Documents", "Documents"),
            ("/../Users/me/Documents", "Documents"),
            ("/System/Volumes/Data/Users/me/Documents", "Documents"),
            ("/system/volumes/data/users/me/desktop", "Desktop"),
            ("/System/Volumes/Data/Users/you", "home of another user"),
            (
                "/System/Volumes/Data/Volumes/USB",
                "removable and network disks",
            ),
            (
                "/System/Volumes/./Data/x/../Users/me/Music",
                "music library",
            ),
            ("/private/var/root", "home of another user"),
            ("/.vol/16777234/2", "special path"),
            ("/.nofollow/Users/me/code", "special path"),
        ] {
            assert_eq!(what(path), Some(expected), "{path}");
        }
    }

    #[test]
    fn similar_names_are_not_protected() {
        for path in [
            "/",
            "/Users",
            "/Users/me",
            "/Users/me/Documents-old",
            "/Users/me/Documents.bak/x",
            "/Users/me/My Documents",
            "/Users/me/git/x/Downloads",
            "/Users/me/git/x/Library/Mail",
            "/Users/me/git/Volumes",
            "/Users/me/Library",
            "/Users/me/Library/Caches",
            "/Users/me/Library/Caches/pip",
            "/Users/me/Library/Application Support",
            "/Users/me/Library/Application Support/Claude",
            "/Users/me/Library/Application Support/com.apple.wallpaper",
            "/Users/me/Library/Containers-old",
            "/Users/me/Library/Developer/Xcode/DerivedData",
            "/Users/me/Pictures",
            "/Users/me/Pictures/photoslibrary",
            "/Users/me/Documents/../code",
            "/Users/Shared/x",
            "/System/Volumes/Data",
            "/System/Volumes/Data/Users/me/code",
            "/private/var/folders/x",
            "/Applications",
            "/opt/homebrew",
        ] {
            assert_eq!(what(path), None, "{path}");
        }
    }

    #[test]
    fn homes_in_unusual_places() {
        let at = |path: &str, home: &str| {
            classify(Path::new(path), Path::new(home), Os::MacOs).map(|p| p.what)
        };
        assert_eq!(at("/var/root/x", "/var/root"), None);
        assert_eq!(
            at("/private/var/root/Desktop", "/var/root"),
            Some("Desktop")
        );
        assert_eq!(at("/Users/me/x", "/var/root"), Some("home of another user"));
        // A home that only a tool uses does not open up the real one.
        assert_eq!(
            at("/Users/me/Documents", "/Users/me/fake"),
            Some("Documents")
        );
        assert_eq!(
            at("/Users/me/fake/Documents", "/Users/me/fake"),
            Some("Documents")
        );
        assert_eq!(at("/Users/me/x", "/"), Some("home of another user"));
        assert_eq!(at("/var/root", "/"), Some("home of another user"));
        // On a removable disk everything is guarded, the home included.
        assert_eq!(
            at("/Volumes/USB/me/code", "/Volumes/USB/me"),
            Some("removable and network disks")
        );
    }

    #[test]
    fn nothing_is_protected_elsewhere() {
        for path in ["/Users/me/Documents", "/Volumes/x", "/a.photoslibrary"] {
            let p = Path::new(path);
            assert_eq!(classify(p, Path::new(HOME), Os::Other), None);
        }
    }

    #[test]
    fn links_are_followed_up_to_the_door() {
        let d = std::env::temp_dir().join(format!("ds-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let home = d.join("home");
        for dir in ["Documents/a", "Library/Caches", "code/x"] {
            std::fs::create_dir_all(home.join(dir)).unwrap();
        }
        let link = |to: PathBuf, at: &str| symlink(to, d.join(at)).unwrap();
        link(home.join("Documents"), "docs");
        link("docs/a".into(), "chain");
        link(home.join("Library"), "lib");
        link(home.clone(), "alias");
        link("loop".into(), "loop");
        link(home.join("code/x"), "x");
        // The home may be a link as well.
        for own in [home.clone(), d.join("alias")] {
            let g = Guard::new(Os::MacOs, &own, &[], false);
            for (path, ok) in [
                ("docs", false),
                ("docs/", false),
                ("docs/a", false),
                ("chain", false),
                ("lib", true),
                ("lib/Containers", false),
                ("alias", true),
                ("alias/Documents", false),
                ("alias/./code/../documents", false),
                // Up from where the link leads, not from where it is.
                ("x/../../Documents", false),
                ("x/../../code", true),
                ("loop", false),
                ("home/code", true),
                ("missing/x", true),
            ] {
                assert_eq!(g.enter(&d.join(path)).is_ok(), ok, "{path}");
            }
            // Below a link, the real location counts.
            let lib = g.enter(&d.join("lib")).unwrap();
            assert!(lib.blocked(&d.join("lib/Containers")).is_some());
            assert!(lib.blocked(&d.join("lib/Caches")).is_none());
            assert!(lib.read_dir(&d.join("lib/Mail")).is_err());
        }
        let all = Guard::new(Os::MacOs, &home, &[], true);
        assert!(all.enter(&d.join("docs")).is_ok());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn hidden_entries_beside_homes_are_left_alone_without_a_word() {
        let g = Guard::new(Os::MacOs, Path::new(HOME), &[], false);
        for (path, reported) in [
            ("/Users/.localized", false),
            ("/System/Volumes/Data/Users/.localized", false),
            ("/Users/.localized/x", false),
            ("/Users/you", true),
            ("/Users/they/.localized", true),
            ("/Users/me/Documents/.localized", true),
        ] {
            let before = g.left_out().len();
            assert!(g.enter(Path::new(path)).is_err(), "{path}");
            assert_eq!(g.left_out().len() > before, reported, "{path}");
        }
        // The user's own home may have such a name.
        let g = Guard::new(Os::MacOs, Path::new("/Users/.me"), &[], false);
        assert!(g.enter(Path::new("/Users/.me/code")).is_ok());
        assert!(g.enter(Path::new("/Users/.me/Desktop")).is_err());
        assert_eq!(g.left_out().len(), 1);
    }

    #[test]
    fn what_does_not_exist_yet_is_judged_by_its_folder() {
        let ask = |p: &Path| match p.to_str().unwrap() {
            "/mnt/share" => Some(true),
            "/" | "/mnt" | "/mnt/share/local" => Some(false),
            _ => None,
        };
        for (path, network) in [
            ("/mnt/share", true),
            ("/mnt/share/new/plan.json", true),
            ("/mnt/share/local/plan.json", false),
            ("/mnt/plan.json", false),
            ("/new/plan.json", false),
        ] {
            assert_eq!(closest(Path::new(path), ask), network, "{path}");
        }
    }

    #[test]
    fn knows_which_folders_contain_protected_ones() {
        let g = Guard::new(Os::MacOs, Path::new(HOME), &[], false);
        for (dir, has) in [
            ("/", true),
            ("/Users", true),
            ("/Users/me", true),
            ("/Users/me/Library", true),
            ("/Users/me/code", false),
            ("/opt", false),
        ] {
            assert_eq!(g.has_places_below(Path::new(dir)), has, "{dir}");
        }
    }
}
