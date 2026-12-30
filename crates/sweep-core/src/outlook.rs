//! Whether something is worth keeping: not only "can it be rebuilt" but "will it be used
//! again". Pure functions: callers gather the facts, so the same facts give the same answer.
//!
//! An outlook never makes anything removable. `Delete` is only for what is positively known
//! to be finished or unused; whatever cannot be told is `Ask`.

use crate::git::{GitInfo, MergeState};
use crate::host::{Answer, HostInfo, PullRequest};
use crate::model::{Candidate, CandidateStatus, Kind, LoginRisk};
use serde::{Deserialize, Serialize};

/// Untouched for this many days counts as no longer used.
pub const STALE_DAYS: u64 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Keep,
    Delete,
    /// Only the human can tell.
    Ask,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outlook {
    pub verdict: Verdict,
    /// One line for the human.
    pub why: String,
    /// What happens after deleting it.
    pub if_deleted: String,
}

/// Whether the contents are used again at all.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reuse {
    /// Worth keeping while it is in use.
    #[default]
    Expected,
    /// Leftovers, such as installers of updates that are already in place.
    Unlikely,
}

type Decision = (Verdict, String);

fn keep(why: impl Into<String>) -> Decision {
    (Verdict::Keep, why.into())
}

fn delete(why: impl Into<String>) -> Decision {
    (Verdict::Delete, why.into())
}

fn ask(why: impl Into<String>) -> Decision {
    (Verdict::Ask, why.into())
}

fn days(n: u64) -> String {
    match n {
        0 => "today".into(),
        1 => "1 day ago".into(),
        n => format!("{n} days ago"),
    }
}

/// What the candidate itself settles, before asking how likely it is to be used again.
fn settled(c: &Candidate) -> Option<Decision> {
    match &c.status {
        CandidateStatus::Protected => return Some(keep("protected: holds sign-ins or profiles")),
        CandidateStatus::BlockedRunning { apps } => {
            return Some(keep(format!("in use by {}", apps.join(", "))))
        }
        CandidateStatus::Unreadable { .. } => return Some(ask("could not be read")),
        CandidateStatus::Ready => {}
    }
    if !c.regenerable {
        return Some(ask("cannot be rebuilt"));
    }
    if c.login_risk != LoginRisk::None {
        return Some(ask("deleting it may sign you out"));
    }
    None
}

fn if_deleted(c: &Candidate) -> &'static str {
    if !c.regenerable {
        return "What is inside is lost for good.";
    }
    match c.kind {
        Kind::PackageCache => {
            "The next install downloads the packages again: slower, and needs a network."
        }
        Kind::BuildArtifact => {
            "The next build or install starts from scratch and takes longer; sources are untouched."
        }
        Kind::Cache => "It fills up again when used; the first use is slower.",
        Kind::Media => "It is downloaded again when needed.",
        Kind::VmImage | Kind::Profile | Kind::AppData => "What is inside is lost for good.",
    }
}

fn outlook(c: &Candidate, (verdict, why): Decision) -> Outlook {
    Outlook {
        verdict,
        why,
        if_deleted: if_deleted(c).into(),
    }
}

/// For locations known to the rule packs. `unused_days`: since any file in it was last read,
/// written or linked; `None` if that could not be told.
pub fn for_cache(c: &Candidate, reuse: Reuse, unused_days: Option<u64>) -> Outlook {
    let decision = settled(c).unwrap_or_else(|| match (reuse, unused_days) {
        (Reuse::Unlikely, _) => delete("leftovers that are not used again"),
        (_, None) => ask("could not tell when it was last used"),
        (_, Some(d)) if d < STALE_DAYS => keep(format!("last used {}", days(d))),
        (_, Some(d)) => delete(format!("last used {}", days(d))),
    });
    outlook(c, decision)
}

#[derive(Debug, Clone, Copy)]
pub struct ProjectFacts<'a> {
    /// Days since the project was edited or its artifact was used, whichever is later.
    pub unused_days: u64,
    /// From this many days on it counts as no longer used.
    pub stale_days: u64,
    /// `None` outside git.
    pub git: Option<&'a GitInfo>,
    /// `None` unless the human asked to query the host.
    pub host: Option<&'a HostInfo>,
}

/// Work in the checkout that exists nowhere else, or `None` if none is known.
/// `finished_commit`: HEAD of a pull request that the host said is over; the host keeps it.
pub fn unfinished(git: &GitInfo, finished_commit: Option<&str>) -> Option<&'static str> {
    let finished = finished_commit.is_some() && git.commit.as_deref() == finished_commit;
    if git.uncommitted == Some(true) {
        Some("has uncommitted or untracked files")
    } else if git.has_remote == Some(true) && git.unpushed == Some(true) && !finished {
        Some("has commits that are not on the remote")
    } else {
        None
    }
}

/// The commit whose pull request is over, if that is what the checkout is at.
pub fn finished_commit<'a>(git: &'a GitInfo, host: Option<&HostInfo>) -> Option<&'a str> {
    let over = matches!(
        host?.pull_request,
        PullRequest::Merged | PullRequest::Closed
    );
    git.commit.as_deref().filter(|_| over)
}

/// For build artifacts in project folders.
pub fn for_project(c: &Candidate, f: &ProjectFacts) -> Outlook {
    outlook(c, settled(c).unwrap_or_else(|| judge_project(f)))
}

fn judge_project(f: &ProjectFacts) -> Decision {
    let used = format!("last used {}", days(f.unused_days));
    let stale = f.unused_days >= f.stale_days;
    // Without proof that the work is over, only age speaks for deleting.
    let unclear = |why: &str| {
        if stale {
            ask(format!("{used}, but {why}"))
        } else {
            keep(used.clone())
        }
    };
    let Some(git) = f.git else {
        return unclear("not tracked by git, so nothing tells whether it is finished");
    };
    if let Some(why) = unfinished(git, finished_commit(git, f.host)) {
        return keep(why);
    }
    if f.host.is_some_and(|h| h.pull_request == PullRequest::Open) {
        return keep("its pull request is still open");
    }
    if git.has_remote == Some(false) {
        return unclear("the repository has no remote");
    }
    if git.has_remote.is_none() || git.uncommitted.is_none() || git.unpushed.is_none() {
        return unclear("git cannot tell whether there is unfinished work");
    }
    // Commits brought in by a merge commit are proof enough without the host.
    if git.state == MergeState::Merged {
        return delete("its branch was merged into the default branch");
    }
    if let Some(host) = f.host {
        match host.pull_request {
            PullRequest::Merged => return delete("its pull request was merged"),
            PullRequest::Closed => return delete("its pull request was closed"),
            PullRequest::Unknown => {
                return unclear("the host did not say whether a pull request is open")
            }
            PullRequest::Open | PullRequest::None => {}
        }
        match host.archived {
            Answer::Yes => return delete("the repository is archived"),
            Answer::Unknown => {
                return unclear("the host did not say whether the repository is archived")
            }
            Answer::No => {}
        }
    }
    if stale {
        delete(format!("{used}, and everything is on the remote"))
    } else {
        keep(used)
    }
}

/// For a whole folder with sources. Never `Delete`: it may be the only copy.
/// `None` when there is nothing to report: it has a remote, or is still in use.
pub fn for_local_folder(
    in_git: bool,
    has_remote: Option<bool>,
    unused_days: u64,
    stale_days: u64,
) -> Option<Outlook> {
    if unused_days < stale_days || (in_git && has_remote == Some(true)) {
        return None;
    }
    let why = match (in_git, has_remote) {
        (false, _) => "not in git",
        (true, Some(_)) => "in git without a remote",
        (true, None) => "in git, but its remotes could not be read",
    };
    Some(Outlook {
        verdict: Verdict::Ask,
        why: format!(
            "last changed {}; {why}, so this may be the only copy",
            days(unused_days)
        ),
        if_deleted: "The sources are lost for good unless there is another copy.".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Action;
    use Verdict::*;

    fn cand(kind: Kind) -> Candidate {
        Candidate {
            rule_id: "t".into(),
            title: "t".into(),
            path: "/w/a/target".into(),
            bytes: 1,
            kind,
            login_risk: LoginRisk::None,
            regenerable: true,
            action: Action::Delete,
            status: CandidateStatus::Ready,
            note: None,
            outlook: None,
            home: "/w".into(),
        }
    }

    /// Clean, pushed, not merged.
    fn clean() -> GitInfo {
        GitInfo {
            state: MergeState::Unmerged,
            branch: Some("topic".into()),
            base: Some("origin/main".into()),
            commit: Some("c1".into()),
            has_remote: Some(true),
            uncommitted: Some(false),
            unpushed: Some(false),
        }
    }

    fn host(archived: Answer, pull_request: PullRequest) -> HostInfo {
        HostInfo {
            archived,
            pull_request,
            note: None,
        }
    }

    #[test]
    fn caches_are_kept_while_used() {
        let c = cand(Kind::PackageCache);
        for (reuse, unused, want) in [
            (Reuse::Expected, Some(0), Keep),
            (Reuse::Expected, Some(STALE_DAYS - 1), Keep),
            (Reuse::Expected, Some(STALE_DAYS), Delete),
            (Reuse::Expected, None, Ask),
            (Reuse::Unlikely, Some(0), Delete),
            (Reuse::Unlikely, None, Delete),
        ] {
            let got = for_cache(&c, reuse, unused);
            assert_eq!(got.verdict, want, "{reuse:?} {unused:?}");
            assert_eq!(got, for_cache(&c, reuse, unused));
        }
    }

    #[test]
    fn what_must_not_be_deleted_is_settled_first() {
        let git = clean();
        let h = host(Answer::Yes, PullRequest::Merged);
        let facts = ProjectFacts {
            unused_days: 999,
            stale_days: 0,
            git: Some(&git),
            host: Some(&h),
        };
        let mut running = cand(Kind::BuildArtifact);
        running.status = CandidateStatus::BlockedRunning {
            apps: vec!["cargo".into()],
        };
        let mut protected = cand(Kind::Profile);
        protected.status = CandidateStatus::Protected;
        let mut unreadable = cand(Kind::Cache);
        unreadable.status = CandidateStatus::Unreadable { hint: "".into() };
        let mut vm = cand(Kind::VmImage);
        vm.regenerable = false;
        let mut login = cand(Kind::Cache);
        login.login_risk = LoginRisk::Possible;
        for (c, want) in [
            (running, Keep),
            (protected, Keep),
            (unreadable, Ask),
            (vm, Ask),
            (login, Ask),
        ] {
            assert_eq!(for_cache(&c, Reuse::Unlikely, Some(999)).verdict, want);
            assert_eq!(for_project(&c, &facts).verdict, want);
        }
    }

    #[test]
    fn project_cases() {
        use Answer::{No, Unknown, Yes};
        use PullRequest as Pr;
        let dirty = GitInfo {
            uncommitted: Some(true),
            ..clean()
        };
        let unpushed = GitInfo {
            unpushed: Some(true),
            ..clean()
        };
        let merged = GitInfo {
            state: MergeState::Merged,
            ..clean()
        };
        let local = GitInfo {
            has_remote: Some(false),
            unpushed: Some(true),
            ..clean()
        };
        let dirty_local = GitInfo {
            uncommitted: Some(true),
            ..local.clone()
        };
        let unclear = GitInfo {
            uncommitted: None,
            ..clean()
        };
        let clean = clean();
        // (git, host, verdict when used recently, verdict when stale)
        let cases: Vec<(Option<&GitInfo>, Option<HostInfo>, Verdict, Verdict)> = vec![
            (None, None, Keep, Ask),
            (Some(&clean), None, Keep, Delete),
            (Some(&merged), None, Delete, Delete),
            (Some(&dirty), None, Keep, Keep),
            (Some(&unpushed), None, Keep, Keep),
            (Some(&local), None, Keep, Ask),
            (Some(&dirty_local), None, Keep, Keep),
            (Some(&unclear), None, Keep, Ask),
            // The host knows more.
            (Some(&clean), Some(host(Yes, Pr::None)), Delete, Delete),
            (Some(&clean), Some(host(No, Pr::None)), Keep, Delete),
            (Some(&clean), Some(host(No, Pr::Merged)), Delete, Delete),
            (Some(&clean), Some(host(No, Pr::Closed)), Delete, Delete),
            (Some(&clean), Some(host(No, Pr::Open)), Keep, Keep),
            (Some(&clean), Some(host(Yes, Pr::Open)), Keep, Keep),
            (Some(&merged), Some(host(No, Pr::Open)), Keep, Keep),
            // Asked, but no answer: never `Delete` because of age alone.
            (Some(&clean), Some(host(Unknown, Pr::Unknown)), Keep, Ask),
            (Some(&clean), Some(host(Unknown, Pr::None)), Keep, Ask),
            (Some(&clean), Some(host(Yes, Pr::Unknown)), Keep, Ask),
            // Squash-merged and the remote branch is gone, but the host has the commit.
            (Some(&unpushed), Some(host(No, Pr::Merged)), Delete, Delete),
            // Unfinished work wins over anything the host says.
            (Some(&unpushed), Some(host(Yes, Pr::None)), Keep, Keep),
            (Some(&dirty), Some(host(Yes, Pr::Merged)), Keep, Keep),
            (Some(&unclear), Some(host(Yes, Pr::Merged)), Keep, Ask),
        ];
        let c = cand(Kind::BuildArtifact);
        for (i, (git, host, recent, stale)) in cases.iter().enumerate() {
            for (unused_days, want) in [(3, recent), (STALE_DAYS, stale)] {
                let facts = ProjectFacts {
                    unused_days,
                    stale_days: STALE_DAYS,
                    git: *git,
                    host: host.as_ref(),
                };
                let got = for_project(&c, &facts);
                assert_eq!(got.verdict, *want, "case {i}, {unused_days} days: {got:?}");
                assert_eq!(got, for_project(&c, &facts));
            }
        }
    }

    #[test]
    fn finished_commit_only_covers_itself() {
        let mut git = clean();
        git.unpushed = Some(true);
        assert!(unfinished(&git, None).is_some());
        assert!(unfinished(&git, Some("c0")).is_some());
        assert!(unfinished(&git, Some("c1")).is_none());
        git.commit = None;
        assert!(unfinished(&git, None).is_some());
    }

    #[test]
    fn local_folders_are_never_deleted() {
        for (in_git, remote, unused, reported) in [
            (true, Some(true), 999, false),
            (true, Some(false), 29, false),
            (true, Some(false), 30, true),
            (true, None, 30, true),
            (false, None, 30, true),
            (false, None, 0, false),
        ] {
            let got = for_local_folder(in_git, remote, unused, 30);
            assert_eq!(got.is_some(), reported, "{in_git} {remote:?} {unused}");
            assert!(got.is_none_or(|o| o.verdict == Ask));
        }
    }
}
