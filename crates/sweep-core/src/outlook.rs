//! Whether something is worth keeping: not only "can it be rebuilt" but "will it be used
//! again". Pure functions: callers gather the facts, so the same facts give the same answer.
//!
//! An outlook never makes anything removable. `Delete` is only for what is positively known
//! to be finished or unused; whatever cannot be told is `Ask`.

use crate::git::{GitFiles, GitInfo, MergeState};
use crate::host::{Answer, HostInfo, PullRequest};
use crate::model::{Candidate, CandidateStatus, Kind, LoginRisk};
use serde::{Deserialize, Serialize};

/// Untouched for this many days counts as no longer used.
pub const STALE_DAYS: u64 = 30;

/// From how many days on a project counts as no longer used, given how long the listed ones
/// have to be idle. Listing more must not make more of them look unused.
pub fn stale_days(min_idle_days: Option<u64>) -> u64 {
    min_idle_days.unwrap_or(0).max(STALE_DAYS)
}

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

/// Why the measured times and sizes do not speak for all that deleting would remove.
pub const IS_LINK: &str = "it is a symbolic link, and what it points to was not measured";
pub const OTHER_FILESYSTEM: &str =
    "another file system is mounted inside, which was not measured but would be emptied";
pub const REPOSITORY: &str =
    "there is a git repository inside, which may hold work that exists nowhere else";
pub const GIT_FILES: &str = "files inside are tracked by git, or neither tracked nor ignored";
pub const PROTECTED: &str =
    "macOS protects something inside, which was not measured but would be deleted";
pub const GIT_NOT_ASKED: &str = "git was not asked, because it could open a location that macOS protects, so nothing tells whether there is unfinished work";
pub const GIT_NOT_ASKED_BEFORE: &str = "git was not asked when the plan was made, because it could have opened a location that macOS protects, and cannot tell now whether there is unfinished work";
pub const MAYBE_LATEST: &str =
    "it may be the newest version, which its rule keeps: macOS protects a place where there could be others";
pub const UNREADABLE: &str = "part of it could not be read, so nothing tells when it was last used";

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
        CandidateStatus::Unblocked => {}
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
/// written or linked; `None` if that could not be told. `unmeasured`: why that is not all.
pub fn for_cache(
    c: &Candidate,
    reuse: Reuse,
    unmeasured: Option<&str>,
    unused_days: Option<u64>,
) -> Outlook {
    let measured = settled(c).or_else(|| unmeasured.map(ask));
    let decision = measured.unwrap_or_else(|| match (reuse, unused_days) {
        (Reuse::Unlikely, _) => delete("leftovers that are not used again"),
        (_, None) => ask("could not tell when it was last used"),
        (_, Some(d)) if d < STALE_DAYS => keep(format!("last used {}", days(d))),
        (_, Some(d)) => delete(format!("last used {}", days(d))),
    });
    outlook(c, decision)
}

#[derive(Debug, Clone, Copy)]
pub struct ProjectFacts<'a> {
    /// Days since the project changed.
    pub idle_days: u64,
    /// Days since its artifact was used; `None` if that could not be told.
    pub artifact_unused_days: Option<u64>,
    /// From this many days on it counts as no longer used.
    pub stale_days: u64,
    /// Why part of it could not be looked at, and may have been used later than the rest.
    pub unmeasured: Option<&'a str>,
    /// `None` outside git.
    pub git: Option<&'a GitInfo>,
    /// Whether git tracks or would report files inside; `None` if it could not tell.
    pub git_files: Option<bool>,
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

/// Why something the human did not name is no longer to be deleted, although it was when the
/// plan was made. `used_since`: its files were read, written or linked after that,
/// or its folders changed.
pub fn no_longer_delete(now: Option<&Outlook>, used_since: bool) -> Option<String> {
    let Some(now) = now else {
        return Some("could not tell whether it is still to be deleted".into());
    };
    match now.verdict {
        Verdict::Keep => Some(format!("now to be kept: {}", now.why)),
        Verdict::Ask => Some(format!("now for the human to decide: {}", now.why)),
        // Finished work counts as `Delete` however recent, but only as it was then.
        Verdict::Delete => used_since
            .then(|| "was used after the plan was made, or something was moved into it".into()),
    }
}

/// Work that the checkout around something the human named has gained since the plan was
/// made. What was there already was the human's choice.
pub fn new_work(then: Option<&GitInfo>, now: Option<&GitInfo>) -> Option<&'static str> {
    const UNKNOWN: &str = "git can no longer tell whether there is unfinished work";
    let Some(now) = now else {
        return then.map(|_| UNKNOWN);
    };
    let was = |f: fn(&GitInfo) -> Option<bool>| then.and_then(f);
    let same_commit = then.is_some_and(|t| t.commit.is_some() && t.commit == now.commit);
    if now.uncommitted == Some(true) && was(|g| g.uncommitted) != Some(true) {
        return Some("has new uncommitted or untracked files");
    }
    if now.unpushed == Some(true) && !(same_commit && was(|g| g.unpushed) == Some(true)) {
        return Some("has new commits that are not on a remote");
    }
    let lost = |f: fn(&GitInfo) -> Option<bool>| was(f).is_some() && f(now).is_none();
    (lost(|g| g.uncommitted) || lost(|g| g.unpushed)).then_some(UNKNOWN)
}

/// Why something the human named is to be left alone after all: what git sees inside is not
/// what it saw when the plan was made. Without a record nothing may be there.
pub fn new_files(then: Option<&GitFiles>, now: Option<&GitFiles>) -> Option<&'static str> {
    match (then, now) {
        (Some(then), Some(now)) if then == now => None,
        (None, Some(now)) if !now.any() => None,
        (None, None) => None,
        (Some(_), None) => Some("git can no longer tell which files inside are not build output"),
        (_, Some(_)) => {
            Some("files inside that git tracks or does not ignore changed after the plan was made")
        }
    }
}

/// Whether what the host said about `then` still holds for `now`: it was about one commit
/// of one branch.
pub fn same_checkout(then: &GitInfo, now: &GitInfo) -> bool {
    then.commit.is_some() && then.commit == now.commit && then.branch == now.branch
}

/// For build artifacts in project folders.
pub fn for_project(c: &Candidate, f: &ProjectFacts) -> Outlook {
    outlook(c, settled(c).unwrap_or_else(|| judge_project(f)))
}

fn judge_project(f: &ProjectFacts) -> Decision {
    // The two can be far apart, so say which is which.
    let used = format!(
        "{}, project last changed {}",
        match f.artifact_unused_days {
            Some(d) => format!("build output last used {}", days(d)),
            None => "nothing tells when the build output was last used".into(),
        },
        days(f.idle_days)
    );
    // Whichever is later counts.
    let unused_days = f.idle_days.min(f.artifact_unused_days.unwrap_or(u64::MAX));
    let stale = unused_days >= f.stale_days;
    // Without proof that the work is over, only age speaks for deleting.
    let unclear = |why: &str| {
        if stale {
            ask(format!("{used}, but {why}"))
        } else {
            keep(format!("{used}; {why}"))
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
    if let Some(why) = f.unmeasured {
        return ask(why);
    }
    if f.git_files == Some(true) {
        return ask(GIT_FILES);
    }
    if git.has_remote == Some(false) {
        return unclear("the repository has no remote");
    }
    if git.has_remote.is_none()
        || git.uncommitted.is_none()
        || git.unpushed.is_none()
        || f.git_files.is_none()
    {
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
            status: CandidateStatus::Unblocked,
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
            let got = for_cache(&c, reuse, None, unused);
            assert_eq!(got.verdict, want, "{reuse:?} {unused:?}");
            assert_eq!(got, for_cache(&c, reuse, None, unused));
            for why in [IS_LINK, OTHER_FILESYSTEM, UNREADABLE] {
                let got = for_cache(&c, reuse, Some(why), unused);
                assert_eq!((got.verdict, got.why.as_str()), (Ask, why));
            }
        }
    }

    #[test]
    fn what_must_not_be_deleted_is_settled_first() {
        let git = clean();
        let h = host(Answer::Yes, PullRequest::Merged);
        let facts = ProjectFacts {
            idle_days: 999,
            artifact_unused_days: Some(999),
            stale_days: 0,
            unmeasured: None,
            git: Some(&git),
            git_files: Some(false),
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
            assert_eq!(
                for_cache(&c, Reuse::Unlikely, None, Some(999)).verdict,
                want
            );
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
                    idle_days: unused_days,
                    artifact_unused_days: Some(unused_days),
                    stale_days: STALE_DAYS,
                    unmeasured: None,
                    git: *git,
                    git_files: Some(false),
                    host: host.as_ref(),
                };
                let got = for_project(&c, &facts);
                assert_eq!(got.verdict, *want, "case {i}, {unused_days} days: {got:?}");
                assert_eq!(got, for_project(&c, &facts));
                // What could not be read may have been used since.
                let unread = ProjectFacts {
                    unmeasured: Some(UNREADABLE),
                    ..facts
                };
                assert_ne!(for_project(&c, &unread).verdict, Delete, "case {i}");
                // So may what is not build output, or cannot be told from it.
                for git_files in [Some(true), None] {
                    let facts = ProjectFacts { git_files, ..facts };
                    assert_ne!(for_project(&c, &facts).verdict, Delete, "case {i}");
                }
            }
        }
    }

    #[test]
    fn the_lower_age_counts_and_both_are_named() {
        let git = clean();
        for (idle_days, artifact_unused_days, verdict, why) in [
            (41, Some(1), Keep, "build output last used 1 day ago, project last changed 41 days ago"),
            (26, Some(45), Keep, "build output last used 45 days ago, project last changed 26 days ago"),
            (0, None, Keep, "nothing tells when the build output was last used, project last changed today"),
            (41, Some(45), Delete, "build output last used 45 days ago, project last changed 41 days ago, and everything is on the remote"),
        ] {
            let facts = ProjectFacts {
                idle_days,
                artifact_unused_days,
                stale_days: STALE_DAYS,
                unmeasured: None,
                git: Some(&git),
                git_files: Some(false),
                host: None,
            };
            let got = for_project(&cand(Kind::BuildArtifact), &facts);
            assert_eq!((got.verdict, got.why.as_str()), (verdict, why));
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
    fn unreadable_parts_leave_it_to_the_human() {
        let c = cand(Kind::BuildArtifact);
        let merged = GitInfo {
            state: MergeState::Merged,
            ..clean()
        };
        for unused_days in [0, 999] {
            let facts = ProjectFacts {
                idle_days: unused_days,
                artifact_unused_days: Some(unused_days),
                stale_days: STALE_DAYS,
                unmeasured: Some(UNREADABLE),
                git: Some(&merged),
                git_files: Some(false),
                host: None,
            };
            assert_eq!(for_project(&c, &facts).verdict, Ask);
        }
    }

    #[test]
    fn listing_more_does_not_make_more_look_unused() {
        for (min_idle, want) in [(None, 30), (Some(0), 30), (Some(7), 30), (Some(60), 60)] {
            assert_eq!(stale_days(min_idle), want, "{min_idle:?}");
        }
    }

    #[test]
    fn only_what_is_still_to_be_deleted_is_deleted() {
        let now = |verdict| Outlook {
            verdict,
            why: "w".into(),
            if_deleted: "".into(),
        };
        for (verdict, used_since, goes) in [
            (Some(Delete), false, true),
            (Some(Delete), true, false),
            (Some(Keep), false, false),
            (Some(Ask), false, false),
            (None, false, false),
        ] {
            let why = no_longer_delete(verdict.map(now).as_ref(), used_since);
            assert_eq!(why.is_none(), goes, "{verdict:?} {used_since}");
        }
    }

    #[test]
    fn named_paths_only_stop_at_new_work() {
        let git = |uncommitted, unpushed, commit: &str| GitInfo {
            uncommitted,
            unpushed,
            commit: Some(commit.into()),
            ..clean()
        };
        let (yes, no) = (Some(true), Some(false));
        let clean = git(no, no, "c1");
        let dirty = git(yes, no, "c1");
        let ahead = git(no, yes, "c1");
        let unclear = git(None, no, "c1");
        for (i, (then, now, goes)) in [
            (Some(&clean), Some(&clean), true),
            (Some(&clean), Some(&git(no, no, "c2")), true),
            (Some(&clean), Some(&dirty), false),
            (Some(&clean), Some(&git(no, yes, "c2")), false),
            // The remote was removed.
            (Some(&clean), Some(&ahead), false),
            // Known when it was named.
            (Some(&dirty), Some(&dirty), true),
            (Some(&ahead), Some(&ahead), true),
            (Some(&ahead), Some(&git(no, yes, "c2")), false),
            (Some(&dirty), Some(&ahead), false),
            (Some(&unclear), Some(&unclear), true),
            (Some(&unclear), Some(&dirty), false),
            (None, None, true),
            (None, Some(&dirty), false),
            // It could be told before.
            (Some(&clean), Some(&unclear), false),
            (Some(&clean), Some(&git(no, None, "c1")), false),
            (Some(&clean), None, false),
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(new_work(then, now).is_none(), goes, "case {i}");
        }
    }

    #[test]
    fn what_the_host_said_is_about_one_commit_of_one_branch() {
        let then = clean();
        let mut now = clean();
        assert!(same_checkout(&then, &now));
        now.branch = Some("other".into());
        assert!(!same_checkout(&then, &now));
        now = clean();
        now.commit = Some("c2".into());
        assert!(!same_checkout(&then, &now));
        now.commit = None;
        assert!(!same_checkout(&now, &now));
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
