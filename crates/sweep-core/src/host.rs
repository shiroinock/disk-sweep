//! What the host of a repository (GitHub or GitHub Enterprise) says about it, through `gh`.
//! Only used when the human asks for it. The repository's name goes to its own host and
//! nowhere else, and only if that is github.com or a host `gh` is signed in to. Anything
//! that goes wrong is `Unknown`.

use crate::git::{self, GitInfo, Head};
use crate::platform::find_program;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Answer {
    Yes,
    No,
    Unknown,
}

/// The pull request of what is checked out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PullRequest {
    /// At least one is open.
    Open,
    /// Merged, and the checkout is at its last commit.
    Merged,
    /// Closed without merging, and the checkout is at its last commit.
    Closed,
    /// Certainly none, or only ones that are over and ended at another commit.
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
        // GitHub ignores case here; comparing repositories should too.
        owner: owner.to_ascii_lowercase(),
        name: name.to_ascii_lowercase(),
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

/// Where pull requests for branches in `known` can be, `repo` being the main remote, and
/// whether there may be more places. With each repository comes what its host said about it.
fn targets(repo: &Repo, known: &[(Repo, Value)]) -> (Vec<Repo>, bool) {
    let mut targets: Vec<Repo> = known.iter().map(|(r, _)| r.clone()).collect();
    let mut elsewhere = false;
    for (r, about) in known {
        if about["fork"].as_bool() == Some(false) {
            continue;
        }
        let parent = about["parent"]["full_name"]
            .as_str()
            .and_then(|n| parse_remote(&format!("https://{}/{n}", r.host)));
        // Forks of the main remote send theirs there. Others may have any number of relatives.
        elsewhere |= r == repo || parent.as_ref() != Some(repo);
        targets.extend(parent.filter(|p| !targets.contains(p)));
    }
    (targets, elsewhere)
}

/// One answer from those for each place and branch, each with whether a finished pull request
/// there finishes the checkout. `complete`: these are all there can be.
fn combine(found: &[(PullRequest, bool)], complete: bool) -> PullRequest {
    use PullRequest::*;
    let any = |state| found.iter().any(|(p, _)| *p == state);
    if any(Open) {
        Open
    } else if any(Unknown) || !complete {
        Unknown
    } else {
        [Merged, Closed]
            .into_iter()
            .find(|p| found.contains(&(*p, true)))
            .unwrap_or(None)
    }
}

const GITHUB: &str = "github.com";

pub struct Gh {
    /// `None` if it is not installed.
    program: Option<PathBuf>,
    timeout: Duration,
    /// After one query hangs, the rest would too.
    gave_up: AtomicBool,
    /// Hosts other than github.com, and whether `gh` has a stored sign-in for them.
    signed_in: Mutex<HashMap<String, bool>>,
}

impl Gh {
    pub fn new(program: PathBuf, timeout: Duration) -> Self {
        Self {
            program: Some(program),
            timeout,
            gave_up: AtomicBool::new(false),
            signed_in: Mutex::default(),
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
            signed_in: Mutex::default(),
        }
    }

    /// Runs `gh` about `host` and returns what it printed if it succeeded.
    fn run(&self, host: &str, args: &[&str], output: Stdio) -> Option<Vec<u8>> {
        if self.gave_up.load(Ordering::Relaxed) {
            return None;
        }
        let mut cmd = Command::new(self.program.as_ref()?);
        // `gh` sends these to whatever host it is told to ask, and prefers them to the
        // stored sign-in. Which host they are meant for is only known for github.com.
        cmd.env_remove("GH_ENTERPRISE_TOKEN")
            .env_remove("GITHUB_ENTERPRISE_TOKEN");
        if host != GITHUB {
            cmd.env_remove("GH_TOKEN").env_remove("GITHUB_TOKEN");
        }
        let mut child = cmd
            .args(args)
            // Not in a repository, whose config `gh` might read.
            .current_dir("/")
            .env("GH_PROMPT_DISABLED", "1")
            .env("GH_NO_UPDATE_NOTIFIER", "1")
            // The MCP server's stdin carries the protocol.
            .stdin(Stdio::null())
            .stdout(output)
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        let stdout = child.stdout.take();
        let (send, receive) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut out = Vec::new();
            let read = stdout.map_or(Ok(0), |mut s| s.read_to_end(&mut out));
            let _ = send.send(read.map(|_| out));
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
        status.success().then_some(out)
    }

    /// Remotes can name any host, so ask only those the human already trusts with a sign-in.
    fn may_ask(&self, host: &str) -> bool {
        if host == GITHUB {
            return true;
        }
        let mut known = self.signed_in.lock().unwrap_or_else(|e| e.into_inner());
        *known.entry(host.to_string()).or_insert_with(|| {
            // Looks the token up without using the network (`gh auth status` tries it out).
            // Nothing here reads the token.
            let args = ["auth", "token", "--hostname", host];
            self.run(host, &args, Stdio::null()).is_some()
        })
    }

    /// A read-only request to `host`.
    fn get(&self, host: &str, endpoint: &str, fields: &[String]) -> Option<Value> {
        if !self.may_ask(host) {
            return None;
        }
        let mut args = vec!["api", "--method", "GET", "--hostname", host, endpoint];
        for f in fields {
            args.extend(["-f", f]);
        }
        serde_json::from_slice(&self.run(host, &args, Stdio::piped())?).ok()
    }

    fn about(&self, repo: &Repo) -> Option<Value> {
        let endpoint = format!("repos/{}/{}", repo.owner, repo.name);
        self.get(&repo.host, &endpoint, &[])
    }

    /// Ask the host of `root`'s remote about the repository and what is checked out.
    pub fn inspect(&self, root: &Path, git: &GitInfo) -> HostInfo {
        if self.program.is_none() {
            return HostInfo::unknown("gh is not installed");
        }
        let pushed = git::pushed(root, git);
        let Some((pushed, repo)) = pushed.and_then(|p| {
            let repo = parse_remote(&p.main_url)?;
            Some((p, repo))
        }) else {
            return HostInfo::unknown("no remote with a known host");
        };
        let mut complete = pushed.complete;
        let mut heads: Vec<Head<Repo>> = Vec::new();
        for h in pushed.heads {
            for url in &h.remote {
                match parse_remote(url) {
                    // Another host is not told about this one's branches.
                    Some(remote) if remote.host == repo.host => {
                        let head = Head {
                            own: h.own && remote == repo,
                            branch: h.branch.clone(),
                            remote,
                        };
                        if !heads.contains(&head) {
                            heads.push(head);
                        }
                    }
                    _ => complete = false,
                }
            }
        }
        self.ask(&repo, git, &heads, complete)
    }

    /// `heads`: branches on `repo`'s host that may hold what is checked out; `complete` if
    /// there can be no others.
    fn ask(&self, repo: &Repo, git: &GitInfo, heads: &[Head<Repo>], complete: bool) -> HostInfo {
        if !self.may_ask(&repo.host) {
            return HostInfo::unknown("gh is not signed in to the host of the remote");
        }
        let Some(about) = self.about(repo) else {
            return HostInfo::unknown("gh got no answer from the host");
        };
        let archived = match about["archived"].as_bool() {
            Some(true) => Answer::Yes,
            Some(false) => Answer::No,
            None => Answer::Unknown,
        };
        let (pull_request, note) = match &git.commit {
            Some(commit) => self.pull_requests(repo, about, git, commit, heads, complete),
            None => (PullRequest::Unknown, Some("nothing is checked out")),
        };
        HostInfo {
            archived,
            pull_request,
            note: note.map(Into::into),
        }
    }

    fn pull_requests(
        &self,
        repo: &Repo,
        about: Value,
        git: &GitInfo,
        commit: &str,
        heads: &[Head<Repo>],
        complete: bool,
    ) -> (PullRequest, Option<&'static str>) {
        let default_branch = about["default_branch"].as_str().map(str::to_string);
        let mut unsure = (!complete).then_some("it may be on the remote under another name");
        // Pull requests are listed by the repository they go to: this one, the ones
        // pushed to, or the originals of those that are forks.
        let mut known: Vec<(Repo, Value)> = vec![(repo.clone(), about)];
        for h in heads {
            if known.iter().all(|(r, _)| *r != h.remote) {
                match self.about(&h.remote) {
                    Some(a) => known.push((h.remote.clone(), a)),
                    None => unsure = Some("gh got no answer about where it was pushed to"),
                }
            }
        }
        let (targets, elsewhere) = targets(repo, &known);
        if elsewhere {
            unsure = Some("a fork: its pull requests may be in another repository");
        }
        let mut found = Vec::new();
        for target in &targets {
            for h in heads {
                // Fresh branches are at the default branch without being it.
                if !h.own && h.remote == *repo && default_branch.as_ref() == Some(&h.branch) {
                    continue;
                }
                // A renamed owner still answers, but only matches by the new name.
                let owner = known
                    .iter()
                    .find(|(r, _)| *r == h.remote)
                    .and_then(|(_, a)| a["owner"]["login"].as_str())
                    .unwrap_or(&h.remote.owner);
                let list = self.get(
                    &target.host,
                    &format!("repos/{}/{}/pulls", target.owner, target.name),
                    &[
                        format!("head={owner}:{}", h.branch),
                        "state=all".into(),
                        format!("per_page={PER_PAGE}"),
                    ],
                );
                // A finished pull request says nothing about a branch that lives on after
                // it, nor about this one if it came from another.
                let finishes = h.own
                    && target == repo
                    && !git::is_long_lived(&h.branch, git.base.as_deref().unwrap_or(""))
                    && default_branch.as_ref() != Some(&h.branch);
                let state = list.map_or(PullRequest::Unknown, |l| pull_request(&l, commit));
                found.push((state, finishes));
            }
        }
        if found.iter().any(|(p, _)| *p == PullRequest::Unknown) {
            unsure = Some("gh could not list the pull requests");
        }
        let all = combine(&found, unsure.is_none());
        (all, unsure.filter(|_| all == PullRequest::Unknown))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::git::MergeState;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;

    /// A `gh` that logs its arguments and tokens and answers from files; no file means failure.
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
            "#!/bin/sh\necho \"$*\" >> '{0}/log'\necho \"$GH_TOKEN $GITHUB_TOKEN $GH_ENTERPRISE_TOKEN $GITHUB_ENTERPRISE_TOKEN\" >> '{0}/env'\nif [ \"$1\" = auth ]; then echo stored; test -e '{0}/signed-in'; exit; fi\ncase \"$6\" in\n*/pulls) cat '{0}/pulls' ;;\n*) cat '{0}/repo' ;;\nesac\n",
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
        for log in ["log", "env"] {
            let _ = std::fs::remove_file(d.join(log));
        }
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

    /// A checkout that is only on the main remote, under its own name.
    fn ask(gh: &Gh, branch: Option<&str>) -> HostInfo {
        let heads: Vec<Head<Repo>> = branch.map(|b| head(repo(), b, true)).into_iter().collect();
        gh.ask(&repo(), &git(branch), &heads, true)
    }

    fn head(remote: Repo, branch: &str, own: bool) -> Head<Repo> {
        Head {
            remote,
            branch: branch.into(),
            own,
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
        let got = ask(&gh, Some("topic"));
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
        // A finished pull request does not finish these.
        for branch in [Some("main"), Some("develop"), None] {
            assert_eq!(ask(&gh, branch).pull_request, PullRequest::None);
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn no_answer_is_unknown() {
        let (gh, d) = fake_gh("none", "", "");
        let got = ask(&gh, Some("topic"));
        assert_eq!(got.archived, Answer::Unknown);
        assert_eq!(got.pull_request, PullRequest::Unknown);
        std::fs::remove_dir_all(&d).unwrap();

        // The repository answers, the pull requests do not.
        let archived = ABOUT.replace("\"archived\":false", "\"archived\":true");
        let (gh, d) = fake_gh("half", &archived, "");
        let got = ask(&gh, Some("topic"));
        assert_eq!(got.archived, Answer::Yes);
        assert_eq!(got.pull_request, PullRequest::Unknown);
        assert!(got.note.is_some());
        std::fs::remove_dir_all(&d).unwrap();

        let fork = ABOUT.replace("\"fork\":false", "\"fork\":true");
        let (gh, d) = fake_gh("fork", &fork, "[]");
        let got = ask(&gh, Some("topic"));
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
            let got = ask(&gh, Some("topic"));
            assert_eq!(got.archived, Answer::Unknown);
        }
        assert!(start.elapsed() < Duration::from_secs(10));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn long_lived_branches_can_have_open_pull_requests() {
        let open = r#"[{"state":"open","merged_at":null,"head":{"sha":"c9"}}]"#;
        let (gh, d) = fake_gh("long", ABOUT, open);
        for branch in ["develop", "release/1.2", "main"] {
            assert_eq!(ask(&gh, Some(branch)).pull_request, PullRequest::Open);
        }
        std::fs::remove_dir_all(&d).unwrap();
        // And without an answer nothing says that there is none.
        let (gh, d) = fake_gh("long-none", ABOUT, "");
        assert_eq!(ask(&gh, Some("develop")).pull_request, PullRequest::Unknown);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn only_hosts_with_a_sign_in_are_asked_and_none_gets_a_token_from_the_environment() {
        const TOKENS: [&str; 4] = [
            "GH_TOKEN",
            "GITHUB_TOKEN",
            "GH_ENTERPRISE_TOKEN",
            "GITHUB_ENTERPRISE_TOKEN",
        ];
        for t in TOKENS {
            std::env::set_var(t, format!("secret-{t}"));
        }
        let read = |d: &Path, f: &str| std::fs::read_to_string(d.join(f)).unwrap();
        // The second is GitHub's own, but not the host that `GH_TOKEN` is for.
        for (i, host) in ["evil.example.com", "evil.ghe.com"].into_iter().enumerate() {
            let there = parse_remote(&format!("https://{host}/o/r")).unwrap();
            let heads = [head(there.clone(), "topic", true)];
            let (gh, d) = fake_gh(&format!("trust{i}"), ABOUT, "[]");
            for _ in 0..2 {
                let got = gh.ask(&there, &git(Some("topic")), &heads, true);
                assert_eq!(got.archived, Answer::Unknown);
                assert_eq!(got.pull_request, PullRequest::Unknown);
            }
            // One offline look at the stored sign-ins.
            assert_eq!(read(&d, "log"), format!("auth token --hostname {host}\n"));
            assert!(!read(&d, "env").contains("secret"), "{host}");
            std::fs::remove_dir_all(&d).unwrap();

            let (gh, d) = fake_gh(&format!("known{i}"), ABOUT, "[]");
            std::fs::write(d.join("signed-in"), "").unwrap();
            let got = gh.ask(&there, &git(Some("topic")), &heads, true);
            assert_eq!(got.pull_request, PullRequest::None);
            assert_eq!(read(&d, "log").lines().count(), 3);
            assert!(!read(&d, "env").contains("secret"), "{host}");
            std::fs::remove_dir_all(&d).unwrap();
        }
        let (gh, d) = fake_gh("trust-github", ABOUT, "[]");
        ask(&gh, Some("topic"));
        assert!(read(&d, "env").contains("secret-GH_TOKEN"));
        assert!(!read(&d, "env").contains("ENTERPRISE"));
        std::fs::remove_dir_all(&d).unwrap();
        for t in TOKENS {
            std::env::remove_var(t);
        }
    }

    #[test]
    fn looks_where_the_branch_was_pushed() {
        let (gh, d) = fake_gh("where", ABOUT, "[]");
        let heads = [
            head(repo(), "topic", true),
            head(repo(), "alias", false),
            // Where a fresh branch starts.
            head(repo(), "main", false),
        ];
        let got = gh.ask(&repo(), &git(Some("topic")), &heads, true);
        assert_eq!(got.pull_request, PullRequest::None);
        let log = std::fs::read_to_string(d.join("log")).unwrap();
        assert!(log.contains("head=o:alias") && !log.contains("head=o:main"));
        // The same answers when there may be more branches.
        let got = gh.ask(&repo(), &git(Some("topic")), &heads, false);
        assert_eq!(got.pull_request, PullRequest::Unknown);
        assert!(got.note.is_some());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn combines_answers() {
        use PullRequest::*;
        for (found, complete, want) in [
            (vec![], true, None),
            (vec![], false, Unknown),
            (vec![(None, true)], true, None),
            (vec![(None, true)], false, Unknown),
            (vec![(Merged, true), (None, false)], true, Merged),
            (vec![(Closed, true), (Merged, true)], true, Merged),
            (vec![(Merged, true)], false, Unknown),
            // Of another branch at the same commit.
            (vec![(None, true), (Merged, false)], true, None),
            (vec![(Merged, true), (Unknown, false)], true, Unknown),
            (vec![(Merged, true), (Open, false)], true, Open),
            (vec![(Unknown, true), (Open, false)], false, Open),
        ] {
            assert_eq!(combine(&found, complete), want, "{found:?} {complete}");
        }
    }

    #[test]
    fn pull_requests_of_forks_can_be_elsewhere() {
        let at = |s: &str| parse_remote(&format!("https://github.com/{s}")).unwrap();
        let plain = json!({"fork": false});
        let fork_of = |s: &str| json!({"fork": true, "parent": {"full_name": s}});
        for (known, want, elsewhere) in [
            (vec![("o/r", plain.clone())], vec!["o/r"], false),
            // Pushed to a fork of the main remote.
            (
                vec![("o/r", plain.clone()), ("me/r", fork_of("O/r"))],
                vec!["o/r", "me/r"],
                false,
            ),
            // The main remote is a fork.
            (vec![("o/r", fork_of("up/r"))], vec!["o/r", "up/r"], true),
            (vec![("o/r", json!({"fork": true}))], vec!["o/r"], true),
            (vec![("o/r", json!({}))], vec!["o/r"], true),
            (
                vec![("o/r", plain), ("me/x", fork_of("up/x"))],
                vec!["o/r", "me/x", "up/x"],
                true,
            ),
        ] {
            let known: Vec<(Repo, Value)> = known.into_iter().map(|(r, a)| (at(r), a)).collect();
            let want: Vec<Repo> = want.into_iter().map(at).collect();
            assert_eq!(targets(&repo(), &known), (want, elsewhere), "{known:?}");
        }
    }
}
