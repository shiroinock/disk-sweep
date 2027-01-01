use crate::git;
use crate::guard::{Guard, Scope};
use crate::model::{Action, Candidate, CandidateStatus, LoginRisk};
use crate::outlook::{self, Verdict};
use crate::projects::{self, Basis, ProjectArtifact};
use crate::rules::Evaluation;
use crate::scan::{is_link, measure, Removals};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// A reviewed, frozen list of deletions. Agents create plans; humans (or an explicitly
/// authorised agent) apply them. `apply` re-evaluates every item against live rules.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Plan {
    pub version: u32,
    pub created_unix: u64,
    pub total_bytes: u64,
    /// Homes the plan was evaluated against; `apply` re-evaluates the same ones.
    #[serde(default)]
    pub homes: Vec<PathBuf>,
    pub items: Vec<PlanItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlanItem {
    pub rule_id: String,
    pub path: PathBuf,
    pub action: Action,
    pub bytes: u64,
    pub login_risk: LoginRisk,
    pub dev: u64,
    pub ino: u64,
    /// Chosen because its checkout was merged; `apply` checks that this still holds.
    #[serde(default)]
    pub require_merged: bool,
    /// The human named this very path, so `apply` only checks for work that is new since.
    #[serde(default)]
    pub by_path: bool,
    /// The outlook it was chosen with. `apply` skips what was `delete` and no longer is;
    /// without a record it is taken to have been `delete`.
    #[serde(default)]
    pub verdict: Option<Verdict>,
    /// For build artifacts: what the outlook was based on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub basis: Option<Basis>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Selection {
    /// Rule IDs to include. Empty with no paths means every unblocked candidate whose
    /// outlook is `delete`.
    #[serde(default)]
    pub rule_ids: Vec<String>,
    #[serde(default)]
    pub paths: Vec<PathBuf>,
    /// Highest login risk allowed. Defaults to `none`.
    #[serde(default = "default_risk")]
    pub max_login_risk: LoginRisk,
    /// Skip candidates smaller than this.
    #[serde(default)]
    pub min_bytes: u64,
    /// Also include things that cannot be rebuilt (VM images, simulator devices).
    /// Only honoured together with explicit `rule_ids` or `paths`.
    #[serde(default)]
    pub include_non_regenerable: bool,
}

fn default_risk() -> LoginRisk {
    LoginRisk::None
}

/// Whether `c` goes into the plan. Something the outlook wants to keep, or cannot judge,
/// needs to be asked for: a cache by its rule, a project's folder by its path.
pub fn selected(c: &Candidate, s: &Selection) -> bool {
    if !eligible(c, s) {
        return false;
    }
    if s.paths.contains(&c.path) {
        return true;
    }
    // A project rule names a kind of folder in many checkouts, not this one.
    s.rule_ids.contains(&c.rule_id) && !is_project(&c.rule_id)
        || c.outlook.as_ref().map(|o| o.verdict) == Some(Verdict::Delete)
}

fn is_project(rule_id: &str) -> bool {
    rule_id.starts_with("project:")
}

/// Whether the selection covers `c` and nothing forbids deleting it, whatever its outlook.
pub fn eligible(c: &Candidate, s: &Selection) -> bool {
    if c.status != CandidateStatus::Unblocked
        || c.action == Action::Keep
        || c.login_risk > s.max_login_risk
        || c.bytes < s.min_bytes
    {
        return false;
    }
    let explicit = !(s.rule_ids.is_empty() && s.paths.is_empty());
    if !(c.regenerable || s.include_non_regenerable && explicit) {
        return false;
    }
    if !explicit {
        return true;
    }
    s.rule_ids.iter().any(|r| r == &c.rule_id) || s.paths.iter().any(|p| p == &c.path)
}

pub fn make_plan(eval: &Evaluation, sel: &Selection, homes: &[PathBuf]) -> Plan {
    let items: Vec<PlanItem> = eval
        .candidates
        .iter()
        .filter(|c| selected(c, sel))
        .filter_map(|c| {
            let m = std::fs::symlink_metadata(&c.path).ok()?;
            Some(PlanItem {
                rule_id: c.rule_id.clone(),
                path: c.path.clone(),
                action: c.action,
                bytes: c.bytes,
                login_risk: c.login_risk,
                dev: m.dev(),
                ino: m.ino(),
                require_merged: false,
                by_path: sel.paths.contains(&c.path),
                verdict: c.outlook.as_ref().map(|o| o.verdict),
                basis: None,
            })
        })
        .collect();
    Plan {
        version: 1,
        created_unix: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        total_bytes: items.iter().map(|i| i.bytes).sum(),
        homes: homes.to_vec(),
        items,
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ApplyReport {
    pub dry_run: bool,
    pub removed: Vec<Removed>,
    pub skipped: Vec<Skipped>,
    pub removed_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Removed {
    pub path: PathBuf,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Skipped {
    pub path: PathBuf,
    pub reason: String,
}

/// Refuse obviously dangerous targets no matter what a rule says.
fn sanity_check(path: &Path, homes: &[PathBuf]) -> Result<()> {
    if !path.is_absolute() {
        bail!("not absolute");
    }
    if path.components().count() < 4 {
        bail!("too close to the filesystem root");
    }
    if homes.iter().any(|h| h == path) {
        bail!("is a home directory");
    }
    Ok(())
}

/// Why `item` is not to be deleted after all, given how things are now.
fn changed(
    item: &PlanItem,
    now: &Candidate,
    artifact: Option<&ProjectArtifact>,
    planned_unix: u64,
) -> Option<String> {
    let basis = item.basis.as_ref();
    if item.by_path {
        let artifact = artifact?;
        let work = outlook::new_work(basis.and_then(|b| b.git.as_ref()), artifact.git.as_ref());
        let files = || {
            let then = basis.and_then(|b| b.git_files.as_ref());
            outlook::new_files(then, artifact.git_files.as_ref()).map(str::to_string)
        };
        // With nothing to compare with, not knowing now is not the same as nothing new.
        let unclear = || {
            let git_tells = artifact.git_files.is_some()
                && artifact
                    .git
                    .as_ref()
                    .is_some_and(|g| g.uncommitted.is_some() && g.unpushed.is_some());
            (basis.is_some_and(|b| b.git_not_asked) && !git_tells)
                .then(|| outlook::GIT_NOT_ASKED_BEFORE.to_string())
        };
        return work
            .map(|w| format!("checkout {w}"))
            .or_else(files)
            .or_else(unclear);
    }
    // Caches can be chosen by their rule whatever the outlook says.
    if item.verdict.is_some_and(|v| v != Verdict::Delete) && !is_project(&item.rule_id) {
        return None;
    }
    let used_since = artifact.is_some_and(|a| {
        let then = basis.map_or(Some(planned_unix as i64), |b| b.last_used);
        // Things moved in keep their own times. Without a record, any time in the second of
        // the plan is fine.
        let dirs_then = basis
            .and_then(|b| b.dirs_modified_ns)
            .unwrap_or((planned_unix as i64 + 1) * 1_000_000_000 - 1);
        a.last_used > then || a.dirs_modified_ns > Some(dirs_then)
    });
    outlook::no_longer_delete(now.outlook.as_ref(), used_since)
}

fn git_not_asked(guard: &Guard, item: &PlanItem) -> Option<&'static str> {
    let project = item.path.parent().filter(|_| is_project(&item.rule_id))?;
    git::is_out_of_reach(guard, project).then_some(outlook::GIT_NOT_ASKED)
}

/// Whether [`apply`] would skip `item` with `strict`, a guard that lets nothing pass.
/// `look_inside`: it is not known yet whether there are protected locations in it.
pub fn needs_protected(strict: &Guard, item: &PlanItem, look_inside: bool) -> bool {
    let Ok(scope) = strict.try_enter(&item.path) else {
        return true;
    };
    git_not_asked(strict, item).is_some() || look_inside && measure(&scope).protected
}

pub fn apply(
    guard: &Guard,
    plan: &Plan,
    live: &Evaluation,
    homes: &[PathBuf],
    dry_run: bool,
) -> ApplyReport {
    let mut rep = ApplyReport {
        dry_run,
        ..Default::default()
    };
    let mut removals = Removals::default();
    for item in &plan.items {
        let skip = |rep: &mut ApplyReport, reason: String| {
            rep.skipped.push(Skipped {
                path: item.path.clone(),
                reason,
            })
        };
        // Before anything looks at it, git included.
        let scope = match guard.enter(&item.path) {
            Ok(s) => s,
            Err(b) => {
                skip(&mut rep, b.to_string());
                continue;
            }
        };
        // Also for what the human named: they do not know of work that git would have shown.
        if let Some(why) = git_not_asked(guard, item) {
            skip(&mut rep, why.into());
            continue;
        }
        // Before the check for running programs, which has to be as close to the removal as
        // possible: reading the history takes a while.
        if item.require_merged && !item.path.parent().is_some_and(|p| git::is_merged(guard, p)) {
            skip(
                &mut rep,
                "checkout is no longer clean and merged into the default branch".into(),
            );
            continue;
        }
        let (artifact, links) = if is_project(&item.rule_id) {
            let basis = item.basis.as_ref();
            projects::revalidate(guard, &item.path, &item.rule_id, basis, Some(&removals)).unzip()
        } else {
            (None, None)
        };
        let live_c = match &artifact {
            Some(a) => Some(&a.candidate),
            None if is_project(&item.rule_id) => None,
            None => live
                .candidates
                .iter()
                .find(|c| c.path == item.path && c.rule_id == item.rule_id),
        };
        let Some(c) = live_c else {
            skip(&mut rep, "no longer matched by its rule".into());
            continue;
        };
        if c.status != CandidateStatus::Unblocked {
            skip(&mut rep, format!("status is now {:?}", c.status));
            continue;
        }
        if let Some(why) = changed(item, c, artifact.as_ref(), plan.created_unix) {
            skip(&mut rep, why);
            continue;
        }
        let (other_filesystem, links) = match (&artifact, links) {
            (Some(a), Some(links)) => (a.other_filesystem, links),
            // `live` can be from long ago.
            _ => {
                let m = measure(&scope);
                if m.protected {
                    skip(&mut rep, outlook::PROTECTED.into());
                    continue;
                }
                (m.other_filesystem, m.links)
            }
        };
        if other_filesystem {
            skip(&mut rep, outlook::OTHER_FILESYSTEM.into());
            continue;
        }
        if artifact.as_ref().is_some_and(|a| a.repository_inside) {
            skip(&mut rep, outlook::REPOSITORY.into());
            continue;
        }
        if is_link(&item.path) {
            skip(&mut rep, outlook::IS_LINK.into());
            continue;
        }
        match std::fs::symlink_metadata(&item.path) {
            Ok(m) if m.dev() == item.dev && m.ino() == item.ino => {}
            Ok(_) => {
                skip(&mut rep, "path was replaced since the plan was made".into());
                continue;
            }
            Err(e) => {
                skip(&mut rep, format!("stat failed: {e}"));
                continue;
            }
        }
        if let Err(e) = sanity_check(&item.path, homes) {
            skip(&mut rep, format!("refused: {e}"));
            continue;
        }
        if dry_run {
            rep.removed_bytes += c.bytes;
            rep.removed.push(Removed {
                path: item.path.clone(),
                bytes: c.bytes,
            });
            continue;
        }
        for (file, changed) in links {
            removals.links.entry(file).or_insert(changed);
        }
        let res = match (item.action, item.path.parent()) {
            (Action::Delete, Some(dir)) => removals.removing_from(dir, || scope.remove(&item.path)),
            (Action::Delete, None) => scope.remove(&item.path),
            (Action::DeleteContents, _) => {
                removals.removing_from(&item.path, || remove_contents(&scope, &live.protected))
            }
            (Action::Keep, _) => Ok(()),
        };
        match res {
            Ok(()) => {
                rep.removed_bytes += c.bytes;
                rep.removed.push(Removed {
                    path: item.path.clone(),
                    bytes: c.bytes,
                });
            }
            Err(e) => skip(&mut rep, format!("remove failed: {e}")),
        }
    }
    rep
}

fn remove_contents(scope: &Scope, protected: &[PathBuf]) -> std::io::Result<()> {
    let mut first_err = None;
    for e in scope.read_dir(scope.path())? {
        let p = e?.path();
        if protected.iter().any(|q| q.starts_with(&p)) {
            continue;
        }
        if let Err(err) = scope.remove(&p) {
            first_err.get_or_insert(err);
        }
    }
    first_err.map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guard::tests::{open_guard, scope};
    use crate::model::{Candidate, Kind};

    fn cand(path: &Path, risk: LoginRisk, status: CandidateStatus) -> Candidate {
        Candidate {
            rule_id: "t".into(),
            title: "t".into(),
            path: path.into(),
            bytes: 10,
            kind: Kind::Cache,
            login_risk: risk,
            regenerable: true,
            action: Action::DeleteContents,
            status,
            note: None,
            outlook: Some(crate::outlook::Outlook {
                verdict: Verdict::Delete,
                why: "".into(),
                if_deleted: "".into(),
            }),
            home: "/".into(),
        }
    }

    #[test]
    fn plan_skips_login_risk_and_blocked() {
        let d = std::env::temp_dir().join(format!("ds-test-{}", std::process::id()));
        for n in ["a", "b", "c"] {
            std::fs::create_dir_all(d.join(n)).unwrap();
        }
        let eval = Evaluation {
            candidates: vec![
                cand(&d.join("a"), LoginRisk::None, CandidateStatus::Unblocked),
                cand(&d.join("b"), LoginRisk::High, CandidateStatus::Unblocked),
                cand(
                    &d.join("c"),
                    LoginRisk::None,
                    CandidateStatus::BlockedRunning {
                        apps: vec!["x".into()],
                    },
                ),
            ],
            protected: vec![],
        };
        let plan = make_plan(&eval, &Selection::default(), &[]);
        assert_eq!(plan.items.len(), 1);
        assert_eq!(plan.items[0].path, d.join("a"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn remove_contents_keeps_protected() {
        let d = std::env::temp_dir().join(format!("ds-test-prot-{}", std::process::id()));
        std::fs::create_dir_all(d.join("cache/junk")).unwrap();
        std::fs::create_dir_all(d.join("cache/profile/Default")).unwrap();
        std::fs::write(d.join("cache/junk/f"), b"x").unwrap();
        remove_contents(&scope(&d.join("cache")), &[d.join("cache/profile/Default")]).unwrap();
        assert!(!d.join("cache/junk").exists());
        assert!(d.join("cache/profile/Default").exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn apply_rechecks_that_the_checkout_is_merged() {
        use crate::git::tests::{merge_topic, repo, run};
        let d = repo("apply");
        run(&d, &["remote", "add", "origin", "https://github.com/o/r"]);
        merge_topic(&d);
        let live = judged(&d);
        let mut plan = make_plan(&live, &Selection::default(), &[]);
        plan.items[0].require_merged = true;
        assert_eq!(
            apply(open_guard(), &plan, &live, &[], true).removed.len(),
            1
        );

        // Work resumed between planning and applying.
        run(&d, &["commit", "-q", "--allow-empty", "-m", "more"]);
        assert_eq!(
            apply(open_guard(), &plan, &live, &[], false).skipped.len(),
            1
        );
        assert!(d.join("target").exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    fn judged(d: &Path) -> Evaluation {
        let mut found = crate::projects::find(&scope(d), 2, 0);
        crate::projects::judge(open_guard(), &mut found, 0, None);
        Evaluation {
            candidates: found.into_iter().map(|a| a.candidate).collect(),
            protected: vec![],
        }
    }

    #[test]
    fn plan_follows_the_outlook_unless_told_otherwise() {
        let everything = Selection::default();
        let by_rule = |id: &str| Selection {
            rule_ids: vec![id.into()],
            ..Default::default()
        };
        let by_path = Selection {
            paths: vec!["/w/a/target".into()],
            ..Default::default()
        };
        use Verdict::*;
        // (rule, verdict, selected by default, by rule, by path)
        for (rule, verdict, default, rule_sel, path_sel) in [
            ("npm", Some(Delete), true, true, true),
            ("npm", Some(Ask), false, true, true),
            ("npm", Some(Keep), false, true, true),
            ("npm", None, false, true, true),
            ("project:rust:target", Some(Delete), true, true, true),
            ("project:rust:target", Some(Ask), false, false, true),
            ("project:rust:target", None, false, false, true),
            ("project:rust:target", Some(Keep), false, false, true),
        ] {
            let mut c = cand(
                Path::new("/w/a/target"),
                LoginRisk::None,
                CandidateStatus::Unblocked,
            );
            c.rule_id = rule.into();
            c.outlook = verdict.map(|verdict| crate::outlook::Outlook {
                verdict,
                why: "".into(),
                if_deleted: "".into(),
            });
            let got = [&everything, &by_rule(rule), &by_path].map(|s| selected(&c, s));
            assert_eq!(got, [default, rule_sel, path_sel], "{rule} {verdict:?}");
            // An outlook never makes something removable that was not.
            c.status = CandidateStatus::Protected;
            for s in [&everything, &by_rule(rule), &by_path] {
                assert!(!selected(&c, s));
            }
        }
    }

    /// A pushed checkout with a `target`, planned as unused or by its path.
    fn planned(d: &Path, by_path: bool) -> (Plan, Evaluation) {
        planned_with(d, by_path, None)
    }

    fn planned_with(
        d: &Path,
        by_path: bool,
        host: Option<crate::host::HostInfo>,
    ) -> (Plan, Evaluation) {
        let mut found = projects::find(&scope(d), 2, 0);
        projects::judge(open_guard(), &mut found, 0, None);
        found[0].host = host;
        let basis = Basis::new(&found[0], 0);
        let live = Evaluation {
            candidates: found.into_iter().map(|a| a.candidate).collect(),
            protected: vec![],
        };
        let mut sel = Selection::default();
        if by_path {
            sel.paths.push(d.join("target"));
        }
        let mut plan = make_plan(&live, &sel, &[]);
        assert_eq!(plan.items.len(), 1);
        plan.items[0].basis = Some(basis);
        // What `apply` reads went through a file.
        let plan = serde_json::from_slice(&serde_json::to_vec(&plan).unwrap()).unwrap();
        (plan, live)
    }

    fn pushed_repo(tag: &str) -> PathBuf {
        use crate::git::tests::{repo, run};
        let d = repo(tag);
        run(&d, &["remote", "add", "origin", "https://github.com/o/r"]);
        run(&d, &["update-ref", "refs/remotes/origin/topic", "topic"]);
        d
    }

    fn reason(plan: &Plan, live: &Evaluation) -> Option<String> {
        let mut rep = apply(open_guard(), plan, live, &[], true);
        assert_eq!(rep.removed.len() + rep.skipped.len(), 1);
        rep.skipped.pop().map(|s| s.reason)
    }

    #[test]
    fn apply_skips_checkouts_where_work_went_on() {
        use crate::git::tests::run;
        let d = pushed_repo("resumed");
        let (plan, live) = planned(&d, false);
        let (named, _) = planned(&d, true);
        assert_eq!(reason(&plan, &live), None);
        assert_eq!(reason(&named, &live), None);

        run(&d, &["commit", "-q", "--allow-empty", "-m", "more"]);
        assert!(reason(&plan, &live).is_some());
        assert!(reason(&named, &live).unwrap().contains("new commits"));
        // Named again, knowing about the commit.
        let (again, _) = planned(&d, true);
        assert_eq!(reason(&again, &live), None);

        std::fs::write(d.join("new.rs"), "").unwrap();
        for p in [&plan, &named, &again] {
            assert_eq!(apply(open_guard(), p, &live, &[], false).skipped.len(), 1);
        }
        assert!(d.join("target").exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn apply_skips_what_git_can_no_longer_tell() {
        use crate::git::tests::{merge_topic, run};
        for case in ["submodules", "filters", "remote", "git"] {
            let d = pushed_repo(&format!("unclear-{case}"));
            run(&d, &["config", "filter.up.clean", "tr a-z A-Z"]);
            std::fs::write(d.join(".gitattributes"), "*.bin filter=up\n").unwrap();
            std::fs::write(d.join("a.bin"), "one").unwrap();
            run(&d, &["add", "."]);
            run(&d, &["commit", "-qm", "files"]);
            run(&d, &["update-ref", "refs/remotes/origin/topic", "topic"]);
            merge_topic(&d);
            let (plan, live) = planned(&d, false);
            let (named, _) = planned(&d, true);
            assert_eq!(reason(&plan, &live), None, "{case}");
            match case {
                "submodules" => std::fs::write(d.join(".gitmodules"), "").unwrap(),
                "filters" => {
                    // Not in the same second as the index.
                    std::thread::sleep(std::time::Duration::from_millis(1100));
                    std::fs::write(d.join("a.bin"), "one").unwrap();
                }
                "remote" => run(&d, &["remote", "remove", "origin"]),
                // As if git did not run at all.
                _ => std::fs::write(d.join(".git/config"), "[broken").unwrap(),
            }
            let why = reason(&plan, &live).expect(case);
            assert!(why.contains("to decide"), "{case}: {why}");
            assert!(reason(&named, &live).is_some(), "{case}");
            std::fs::remove_dir_all(&d).unwrap();
        }
    }

    #[test]
    fn apply_skips_finished_work_that_was_built_again() {
        use crate::git::tests::{merge_topic, run};
        use crate::host::{Answer, HostInfo, PullRequest};
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
        let build = |d: &Path| {
            let f = std::fs::File::create(d.join("target/debug/new")).unwrap();
            f.set_modified(later).unwrap();
        };
        // Merged, seen by git alone.
        let d = pushed_repo("rebuilt");
        merge_topic(&d);
        let (plan, live) = planned(&d, false);
        assert_eq!(reason(&plan, &live), None);
        build(&d);
        assert!(reason(&plan, &live).unwrap().contains("was used after"));
        // An older plan without a record of that.
        let mut old = plan.clone();
        old.items[0].basis = None;
        old.items[0].verdict = None;
        assert!(reason(&old, &live).unwrap().contains("was used after"));
        std::fs::remove_dir_all(&d).unwrap();

        // Squash-merged, seen by the host.
        let d = pushed_repo("switched");
        let over = HostInfo {
            archived: Answer::No,
            pull_request: PullRequest::Merged,
            note: None,
        };
        let (mut plan, live) = planned_with(&d, false, Some(over));
        // Only the pull request speaks for deleting.
        plan.items[0].basis.as_mut().unwrap().stale_days = 30;
        assert_eq!(reason(&plan, &live), None);
        run(&d, &["checkout", "-qb", "other"]);
        assert!(reason(&plan, &live).is_some());
        run(&d, &["commit", "-q", "--allow-empty", "-m", "more"]);
        run(&d, &["update-ref", "refs/remotes/origin/other", "other"]);
        assert!(reason(&plan, &live).is_some());
        // Back on the finished branch, but the build is of the other one.
        run(&d, &["checkout", "-q", "topic"]);
        assert_eq!(reason(&plan, &live), None);
        build(&d);
        assert!(reason(&plan, &live).unwrap().contains("was used after"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn apply_skips_caches_that_are_used_again() {
        let d = std::env::temp_dir().join(format!("ds-test-used-{}", std::process::id()));
        std::fs::create_dir_all(d.join("cache/x")).unwrap();
        let mut eval = Evaluation {
            candidates: vec![cand(
                &d.join("cache"),
                LoginRisk::None,
                CandidateStatus::Unblocked,
            )],
            protected: vec![],
        };
        let by_rule = Selection {
            rule_ids: vec!["t".into()],
            ..Default::default()
        };
        let by_path = Selection {
            paths: vec![d.join("cache")],
            ..Default::default()
        };
        let plans = [&Selection::default(), &by_rule, &by_path].map(|s| make_plan(&eval, s, &[]));
        for p in &plans {
            assert_eq!(reason(p, &eval), None);
        }
        for verdict in [Verdict::Keep, Verdict::Ask] {
            eval.candidates[0].outlook.as_mut().unwrap().verdict = verdict;
            assert!(reason(&plans[0], &eval).is_some());
            assert!(reason(&plans[1], &eval).is_some());
            assert_eq!(reason(&plans[2], &eval), None);
            // Asked for by its rule although it was to be kept.
            assert_eq!(reason(&make_plan(&eval, &by_rule, &[]), &eval), None);
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn apply_never_follows_a_link() {
        let d = std::env::temp_dir().join(format!("ds-test-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("live")).unwrap();
        std::fs::write(d.join("live/f"), "x").unwrap();
        std::fs::create_dir(d.join("cache")).unwrap();
        let eval = Evaluation {
            candidates: vec![cand(
                &d.join("cache"),
                LoginRisk::None,
                CandidateStatus::Unblocked,
            )],
            protected: vec![],
        };
        let by_path = Selection {
            paths: vec![d.join("cache")],
            ..Default::default()
        };
        let mut plans = [&Selection::default(), &by_path].map(|s| make_plan(&eval, s, &[]));
        std::fs::remove_dir(d.join("cache")).unwrap();
        std::os::unix::fs::symlink(d.join("live"), d.join("cache")).unwrap();
        for p in &mut plans {
            // The inode of the directory can be given to the link.
            let m = std::fs::symlink_metadata(d.join("cache")).unwrap();
            (p.items[0].dev, p.items[0].ino) = (m.dev(), m.ino());
            for dry_run in [true, false] {
                let rep = apply(open_guard(), p, &eval, &[], dry_run);
                assert!(rep.removed.is_empty());
                assert_eq!(rep.skipped[0].reason, outlook::IS_LINK);
            }
        }
        assert!(d.join("live/f").exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn apply_leaves_other_file_systems_alone() {
        use crate::scan::tests::{with_mount_inside, Mounted};
        let eval = |path: &Path| Evaluation {
            candidates: vec![cand(path, LoginRisk::None, CandidateStatus::Unblocked)],
            protected: vec![],
        };
        // Only a dry run.
        if let Some(p) = with_mount_inside() {
            let live = eval(p);
            let plan = make_plan(&live, &Selection::default(), &[]);
            assert_eq!(reason(&plan, &live).unwrap(), outlook::OTHER_FILESYSTEM);
        }

        let d = pushed_repo("mounted");
        let cache = d.join("cache");
        std::fs::create_dir_all(cache.join("part")).unwrap();
        std::fs::create_dir(d.join("target/part")).unwrap();
        let live = eval(&cache);
        let cache_plan = make_plan(&live, &Selection::default(), &[]);
        let (named, named_live) = planned(&d, true);
        for (part, plan, live) in [
            (cache.join("part"), &cache_plan, &live),
            (d.join("target/part"), &named, &named_live),
        ] {
            let Some(_mounted) = Mounted::on(&part) else {
                continue;
            };
            std::fs::write(part.join("f"), "x").unwrap();
            let rep = apply(open_guard(), plan, live, &[], false);
            assert_eq!(rep.skipped[0].reason, outlook::OTHER_FILESYSTEM);
            assert!(part.join("f").exists());
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn removing_one_link_is_no_use_of_the_others() {
        use crate::git::tests::merge_topic;
        let [a, b, c] = ["links-a", "links-b", "links-c"].map(|tag| {
            let d = pushed_repo(tag);
            merge_topic(&d);
            d
        });
        let file = |d: &Path| d.join("target/shared");
        std::fs::write(file(&a), "x").unwrap();
        for d in [&b, &c] {
            std::fs::hard_link(file(&a), file(d)).unwrap();
        }
        let joined = |a_named: bool| {
            let (mut plan, mut live) = planned(&a, a_named);
            for d in [&b, &c] {
                let (p, l) = planned(d, false);
                plan.items.extend(p.items);
                live.candidates.extend(l.candidates);
            }
            (plan, live)
        };
        let wait = || std::thread::sleep(std::time::Duration::from_millis(1100));

        // Linked once more after the plan, as an install from a shared store does. Removing
        // the named one first does not hide that.
        let (plan, live) = joined(true);
        wait();
        std::fs::hard_link(file(&b), b.join("target/new")).unwrap();
        let rep = apply(open_guard(), &plan, &live, &[], false);
        assert_eq!(rep.removed.len(), 1, "{rep:?}");
        assert_eq!(rep.skipped.len(), 2);
        assert!(rep.skipped[0].reason.contains("was used after"));

        std::fs::create_dir(a.join("target")).unwrap();
        std::fs::hard_link(file(&b), file(&a)).unwrap();
        let (plan, live) = joined(false);
        wait();
        let rep = apply(open_guard(), &plan, &live, &[], false);
        assert_eq!(rep.removed.len(), 3, "{rep:?}");
        for d in [&a, &b, &c] {
            assert!(!d.join("target").exists());
            std::fs::remove_dir_all(d).unwrap();
        }
    }

    fn outlook_of(d: &Path) -> (Verdict, String) {
        let o = judged(d).candidates.remove(0).outlook.unwrap();
        (o.verdict, o.why)
    }

    #[test]
    fn repositories_inside_are_left_alone() {
        use crate::git::tests::merge_topic;
        for as_file in [false, true] {
            let d = pushed_repo(&format!("inner-{as_file}"));
            merge_topic(&d);
            assert_eq!(outlook_of(&d).0, Verdict::Delete);
            let (plan, live) = planned(&d, false);
            let (named, _) = planned(&d, true);
            assert_eq!(reason(&named, &live), None);
            let inner = d.join("target/_deps/lib");
            std::fs::create_dir_all(&inner).unwrap();
            std::fs::write(inner.join("edited.c"), "x").unwrap();
            if as_file {
                std::fs::write(inner.join(".git"), "gitdir: /elsewhere\n").unwrap();
            } else {
                std::fs::create_dir(inner.join(".git")).unwrap();
            }
            assert_eq!(outlook_of(&d), (Verdict::Ask, outlook::REPOSITORY.into()));
            // Also when it was there already, and was named.
            let (again, _) = planned(&d, true);
            for p in [&plan, &named, &again] {
                let rep = apply(open_guard(), p, &live, &[], false);
                assert!(
                    rep.skipped[0].reason.contains(outlook::REPOSITORY),
                    "{rep:?}"
                );
            }
            assert!(inner.join("edited.c").exists());
            std::fs::remove_dir_all(&d).unwrap();
        }
    }

    #[test]
    fn tracked_files_inside_leave_it_to_the_human() {
        use crate::git::tests::{merge_topic, run};
        let d = pushed_repo("tracked-inside");
        std::fs::write(d.join("target/notes.md"), "x").unwrap();
        run(&d, &["add", "-f", "target/notes.md"]);
        run(&d, &["commit", "-qm", "notes"]);
        run(&d, &["update-ref", "refs/remotes/origin/topic", "topic"]);
        merge_topic(&d);
        assert_eq!(outlook_of(&d), (Verdict::Ask, outlook::GIT_FILES.into()));
        // Named, knowing about it.
        let (named, live) = planned(&d, true);
        assert_eq!(reason(&named, &live), None);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn named_paths_stop_at_new_files_git_sees_inside() {
        use crate::git::tests::run;
        let d = pushed_repo("new-inside");
        std::fs::write(d.join(".gitignore"), "target/*\n!target/src\n").unwrap();
        std::fs::create_dir(d.join("target/src")).unwrap();
        std::fs::write(d.join("target/src/old.rs"), "x").unwrap();
        std::fs::write(d.join("target/src/tracked.rs"), "x").unwrap();
        run(&d, &["add", "target/src/tracked.rs"]);
        run(&d, &["commit", "-qm", "tracked"]);
        // The checkout is dirty before the plan is made.
        let (named, live) = planned(&d, true);
        std::fs::write(d.join("target/debug/built"), "x").unwrap();
        assert_eq!(reason(&named, &live), None);

        std::fs::write(d.join("target/src/new.rs"), "x").unwrap();
        let why = reason(&named, &live).unwrap();
        assert!(why.contains("files inside"), "{why}");
        std::fs::remove_file(d.join("target/src/new.rs")).unwrap();
        assert_eq!(reason(&named, &live), None);

        std::fs::write(d.join("target/src/tracked.rs"), "edited").unwrap();
        let why = reason(&named, &live).unwrap();
        assert!(why.contains("files inside"), "{why}");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn folders_moved_in_count_as_a_change() {
        use crate::git::tests::merge_topic;
        let d = pushed_repo("moved-in");
        merge_topic(&d);
        let old = d.join(".git/old");
        std::fs::create_dir(&old).unwrap();
        std::fs::write(old.join("f"), "x").unwrap();
        std::fs::write(d.join("target/f"), "x").unwrap();
        let (plan, live) = planned(&d, false);
        // An older plan without a record of the folders.
        let mut unrecorded = plan.clone();
        unrecorded.items[0].basis.as_mut().unwrap().dirs_modified_ns = None;
        for p in [&plan, &unrecorded] {
            assert_eq!(reason(p, &live), None);
        }
        let used = projects::find(&scope(&d), 2, 0)[0].last_used;
        std::thread::sleep(std::time::Duration::from_millis(1100));
        std::fs::rename(&old, d.join("target/debug/old")).unwrap();
        // The listing goes by files alone.
        assert_eq!(projects::find(&scope(&d), 2, 0)[0].last_used, used);
        for p in [&plan, &unrecorded] {
            assert!(reason(p, &live).unwrap().contains("after the plan"));
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn removing_something_inside_is_no_use_of_the_rest() {
        use crate::git::tests::merge_topic;
        let d = pushed_repo("own-change");
        merge_topic(&d);
        let inner = d.join("target/pkg/node_modules");
        std::fs::create_dir_all(&inner).unwrap();
        std::fs::write(d.join("target/pkg/package.json"), "{}").unwrap();
        let (outer_plan, live) = planned(&d, false);
        let mut found = projects::find(&scope(&d.join("target/pkg")), 1, 0);
        projects::judge(open_guard(), &mut found, 0, None);
        let eval = Evaluation {
            candidates: vec![found.remove(0).candidate],
            protected: vec![],
        };
        let sel = Selection {
            paths: vec![inner.clone()],
            ..Default::default()
        };
        let mut plan = make_plan(&eval, &sel, &[]);
        assert_eq!(plan.items.len(), 1);
        plan.items.extend(outer_plan.items);
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let rep = apply(open_guard(), &plan, &live, &[], false);
        assert_eq!(rep.removed.len(), 2, "{rep:?}");
        assert!(!d.join("target").exists());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn sanity_refuses_shallow_paths() {
        assert!(sanity_check(Path::new("/Users/x"), &[]).is_err());
        assert!(sanity_check(Path::new("/Users/x/Library/Caches"), &[]).is_ok());
    }
}
