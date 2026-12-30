//! What the host of a repository (GitHub or GitHub Enterprise) says about it, through `gh`.
//! Only used when the human asks for it. The repository's name goes to its own host and
//! nowhere else. Anything that goes wrong is `Unknown`.

use crate::git::{self, GitInfo};
use crate::platform::find_program;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Answer {
    Yes,
    No,
    Unknown,
}

/// The pull request of the checked-out branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PullRequest {
    /// At least one is open.
    Open,
    /// Merged, and the checkout is at its last commit.
    Merged,
    /// Closed without merging, and the checkout is at its last commit.
    Closed,
    /// No pull request, or only ones that are over and ended at another commit.
    None,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostInfo {
    pub archived: Answer,
    pub pull_request: PullRequest,
    /// Why something is unknown.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl HostInfo {
    pub fn unknown(note: &str) -> Self {
        Self {
            archived: Answer::Unknown,
            pull_request: PullRequest::Unknown,
            note: Some(note.into()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Repo {
    pub host: String,
    pub owner: String,
    pub name: String,
}

/// `https://host/owner/name.git`, `ssh://git@host:22/owner/name` or `git@host:owner/name`.
/// Credentials in the URL are dropped.
pub fn parse_remote(url: &str) -> Option<Repo> {
    let (authority, path) = match url.split_once("://") {
        Some(("https" | "http" | "ssh" | "git", rest)) => rest.split_once('/')?,
        Some(_) => return None,
        None => url.split_once(':')?,
    };
    let host = authority.rsplit('@').next()?;
    let host = host.split(':').next()?;
    // GitHub's SSH endpoint for networks that block port 22.
    let host = if host.eq_ignore_ascii_case("ssh.github.com") {
        "github.com"
    } else {
        host
    };
    let path = path.trim_matches('/');
    let (owner, name) = path.strip_suffix(".git").unwrap_or(path).split_once('/')?;
    // These become part of a command and a URL path.
    let plain = |s: &str| {
        !s.is_empty()
            && !s.starts_with(['.', '-'])
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
    };
    // Repository names may start with a dot (`.github`) but not be `.` or `..`.
    let name_ok = plain(name.strip_prefix('.').unwrap_or(name));
    // Without a dot it is a local path or an alias from `~/.ssh/config`, not a host.
    (plain(host) && host.contains('.') && plain(owner) && name_ok).then(|| Repo {
        host: host.to_ascii_lowercase(),
        owner: owner.into(),
        name: name.into(),
    })
}

/// Page size of the pull request query; a full page may not be all of them.
const PER_PAGE: usize = 100;

/// `list`: the pull requests from this branch. `commit`: what is checked out.
fn pull_request(list: &Value, commit: &str) -> PullRequest {
    let Some(list) = list.as_array() else {
        return PullRequest::Unknown;
    };
    let state = |p: &Value| p["state"].as_str().map(str::to_string);
    if list.iter().any(|p| state(p).as_deref() == Some("open")) {
        return PullRequest::Open;
    }
    if list.len() >= PER_PAGE || list.iter().any(|p| state(p).as_deref() != Some("closed")) {
        return PullRequest::Unknown;
    }
    let mut here = list
        .iter()
        .filter(|p| p["head"]["sha"].as_str() == Some(commit))
        .peekable();
    if here.peek().is_none() {
        PullRequest::None
    } else if here.any(|p| p["merged_at"].is_string()) {
        PullRequest::Merged
    } else {
        PullRequest::Closed
    }
}

pub struct Gh {
    /// `None` if it is not installed.
    program: Option<PathBuf>,
    timeout: Duration,
    /// After one query hangs, the rest would too.
    gave_up: AtomicBool,
}

impl Gh {
    pub fn new(program: PathBuf, timeout: Duration) -> Self {
        Self {
            program: Some(program),
            timeout,
            gave_up: AtomicBool::new(false),
        }
    }

    pub fn find() -> Self {
        find_program("gh", &[])
            .map_or_else(Self::missing, |p| Self::new(p, Duration::from_secs(15)))
    }

    /// Every answer is `Unknown`.
    pub fn missing() -> Self {
        Self {
            program: None,
            timeout: Duration::ZERO,
            gave_up: AtomicBool::new(false),
        }
    }

    /// A read-only request to `host`.
    fn get(&self, host: &str, endpoint: &str, fields: &[String]) -> Option<Value> {
        if self.gave_up.load(Ordering::Relaxed) {
            return None;
        }
        let mut cmd = Command::new(self.program.as_ref()?);
        cmd.args(["api", "--method", "GET", "--hostname", host, endpoint]);
        for f in fields {
            cmd.args(["-f", f]);
        }
        let mut child = cmd
            // Not in a repository, whose config `gh` might read.
            .current_dir("/")
            .env("GH_PROMPT_DISABLED", "1")
            .env("GH_NO_UPDATE_NOTIFIER", "1")
            // The MCP server's stdin carries the protocol.
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let mut stdout = child.stdout.take()?;
        let (send, receive) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut out = Vec::new();
            let _ = send.send(stdout.read_to_end(&mut out).map(|_| out));
        });
        let start = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if start.elapsed() < self.timeout => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                _ => {
                    self.gave_up.store(true, Ordering::Relaxed);
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
            }
        };
        let out = receive.recv_timeout(self.timeout).ok()?.ok()?;
        status.success().then_some(())?;
        serde_json::from_slice(&out).ok()
    }

    /// Ask the host of `root`'s remote about the repository and the checked-out branch.
    pub fn inspect(&self, root: &Path, git: &GitInfo) -> HostInfo {
        if self.program.is_none() {
            return HostInfo::unknown("gh is not installed");
        }
        let Some(repo) = git::remote_url(root).as_deref().and_then(parse_remote) else {
            return HostInfo::unknown("no remote with a known host");
        };
        self.ask(&repo, git)
    }

    fn ask(&self, repo: &Repo, git: &GitInfo) -> HostInfo {
        let endpoint = format!("repos/{}/{}", repo.owner, repo.name);
        let Some(about) = self.get(&repo.host, &endpoint, &[]) else {
            return HostInfo::unknown("gh got no answer from the host");
        };
        let archived = match about["archived"].as_bool() {
            Some(true) => Answer::Yes,
            Some(false) => Answer::No,
            None => Answer::Unknown,
        };
        let mut note = None;
        let pull_request = match (&git.branch, &git.commit) {
            // A finished pull request says nothing about a branch that lives on after it.
            (Some(b), _)
                if git::is_long_lived(b, git.base.as_deref().unwrap_or(""))
                    || about["default_branch"].as_str() == Some(b) =>
            {
                PullRequest::None
            }
            (Some(branch), Some(commit)) => {
                // A renamed owner still answers, but only matches by the new name.
                let owner = about["owner"]["login"].as_str().unwrap_or(&repo.owner);
                let list = self.get(
                    &repo.host,
                    &format!("{endpoint}/pulls"),
                    &[
                        format!("head={owner}:{branch}"),
                        "state=all".into(),
                        format!("per_page={PER_PAGE}"),
                    ],
                );
                match list.map_or(PullRequest::Unknown, |l| pull_request(&l, commit)) {
                    // Pull requests from a fork are listed by the repository it came from.
                    PullRequest::None if about["fork"].as_bool() != Some(false) => {
                        note = Some("a fork: its pull requests may be in the original".into());
                        PullRequest::Unknown
                    }
                    PullRequest::Unknown => {
                        note = Some("gh could not list the pull requests".into());
                        PullRequest::Unknown
                    }
                    known => known,
                }
            }
            _ => PullRequest::None,
        };
        HostInfo {
            archived,
            pull_request,
            note,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::git::MergeState;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;

    /// A `gh` that logs its arguments and answers from files; no file means failure.
    pub(crate) fn fake_gh(tag: &str, repo: &str, pulls: &str) -> (Gh, PathBuf) {
        let d = std::env::temp_dir().join(format!("ds-gh-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        for (name, body) in [("repo", repo), ("pulls", pulls)] {
            if !body.is_empty() {
                std::fs::write(d.join(name), body).unwrap();
            }
        }
        let script = format!(
            "#!/bin/sh\necho \"$*\" >> '{0}/log'\ncase \"$6\" in\n*/pulls) cat '{0}/pulls' ;;\n*) cat '{0}/repo' ;;\nesac\n",
            d.display()
        );
        (gh_script(&d, &script, Duration::from_secs(20)), d)
    }

    fn gh_script(d: &Path, script: &str, timeout: Duration) -> Gh {
        let gh = d.join("gh");
        std::fs::write(&gh, script).unwrap();
        std::fs::set_permissions(&gh, PermissionsExt::from_mode(0o755)).unwrap();
        // Another test forking right now can hold the script open (ETXTBSY).
        for _ in 0..100 {
            match Command::new(&gh).arg("x").stdout(Stdio::null()).spawn() {
                Ok(mut c) => {
                    let _ = c.kill();
                    let _ = c.wait();
                    break;
                }
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
        let _ = std::fs::remove_file(d.join("log"));
        Gh::new(gh, timeout)
    }

    fn repo() -> Repo {
        parse_remote("https://github.com/o/r").unwrap()
    }

    fn git(branch: Option<&str>) -> GitInfo {
        GitInfo {
            state: MergeState::Unmerged,
            branch: branch.map(Into::into),
            base: Some("origin/main".into()),
            commit: Some("c1".into()),
            has_remote: Some(true),
            uncommitted: Some(false),
            unpushed: Some(false),
        }
    }

    const ABOUT: &str =
        r#"{"archived":false,"fork":false,"default_branch":"main","owner":{"login":"o"}}"#;

    #[test]
    fn parses_remotes() {
        for url in [
            "https://github.com/o/r",
            "https://github.com/o/r.git",
            "https://user:secret@GitHub.com/o/r.git/",
            "git@github.com:o/r.git",
            "ssh://git@github.com:22/o/r",
            "ssh://git@ssh.github.com:443/o/r.git",
        ] {
            assert_eq!(parse_remote(url), Some(repo()), "{url}");
        }
        assert_eq!(
            parse_remote("git@github.com:o/.github").unwrap().name,
            ".github"
        );
        for url in [
            "",
            "/srv/git/r.git",
            "../r",
            "file:///srv/o/r",
            "work:o/r",
            "https://github.com/r",
            "https://github.com/o/r/x",
            "https://github.com/o/..",
            "https://github.com/../r",
            "https://github.com/o/r?x=1",
            "https://github.com/{owner}/r",
            "https://-x.com/o/r",
        ] {
            assert_eq!(parse_remote(url), None, "{url}");
        }
    }

    #[test]
    fn reads_pull_requests() {
        let pr = |state: &str, merged: bool, sha: &str| json!({"state": state, "merged_at": merged.then_some("2026-01-01"), "head": {"sha": sha}});
        let open = pr("open", false, "c9");
        let merged = pr("closed", true, "c1");
        let closed = pr("closed", false, "c1");
        let other = pr("closed", true, "c0");
        for (list, want) in [
            (json!([]), PullRequest::None),
            (json!([open]), PullRequest::Open),
            (json!([merged, open]), PullRequest::Open),
            (json!([closed, merged]), PullRequest::Merged),
            (json!([closed]), PullRequest::Closed),
            // Work went on after that pull request.
            (json!([other]), PullRequest::None),
            (json!([other, closed]), PullRequest::Closed),
            (json!(vec![merged; PER_PAGE]), PullRequest::Unknown),
            (json!([{}]), PullRequest::Unknown),
            (json!({"message": "Not Found"}), PullRequest::Unknown),
        ] {
            assert_eq!(pull_request(&list, "c1"), want, "{list}");
        }
    }

    #[test]
    fn asks_only_the_repository_host() {
        let pulls = r#"[{"state":"closed","merged_at":"x","head":{"sha":"c1"}}]"#;
        let (gh, d) = fake_gh("ask", ABOUT, pulls);
        let got = gh.ask(&repo(), &git(Some("topic")));
        assert_eq!(got.archived, Answer::No);
        assert_eq!(got.pull_request, PullRequest::Merged);
        let log = std::fs::read_to_string(d.join("log")).unwrap();
        assert_eq!(
            log.lines().collect::<Vec<_>>(),
            [
                "api --method GET --hostname github.com repos/o/r",
                "api --method GET --hostname github.com repos/o/r/pulls -f head=o:topic -f state=all -f per_page=100",
            ]
        );
        // Long-lived branches and detached checkouts have no pull request of their own.
        for branch in [Some("main"), Some("develop"), None] {
            assert_eq!(
                gh.ask(&repo(), &git(branch)).pull_request,
                PullRequest::None
            );
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn no_answer_is_unknown() {
        let (gh, d) = fake_gh("none", "", "");
        let got = gh.ask(&repo(), &git(Some("topic")));
        assert_eq!(got.archived, Answer::Unknown);
        assert_eq!(got.pull_request, PullRequest::Unknown);
        std::fs::remove_dir_all(&d).unwrap();

        // The repository answers, the pull requests do not.
        let archived = ABOUT.replace("\"archived\":false", "\"archived\":true");
        let (gh, d) = fake_gh("half", &archived, "");
        let got = gh.ask(&repo(), &git(Some("topic")));
        assert_eq!(got.archived, Answer::Yes);
        assert_eq!(got.pull_request, PullRequest::Unknown);
        assert!(got.note.is_some());
        std::fs::remove_dir_all(&d).unwrap();

        let fork = ABOUT.replace("\"fork\":false", "\"fork\":true");
        let (gh, d) = fake_gh("fork", &fork, "[]");
        let got = gh.ask(&repo(), &git(Some("topic")));
        assert_eq!(got.pull_request, PullRequest::Unknown);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn gives_up_on_a_host_that_hangs() {
        let d = std::env::temp_dir().join(format!("ds-gh-hang-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let gh = gh_script(&d, "#!/bin/sh\nexec sleep 30\n", Duration::from_millis(100));
        let start = Instant::now();
        for _ in 0..3 {
            let got = gh.ask(&repo(), &git(Some("topic")));
            assert_eq!(got.archived, Answer::Unknown);
        }
        assert!(start.elapsed() < Duration::from_secs(10));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
