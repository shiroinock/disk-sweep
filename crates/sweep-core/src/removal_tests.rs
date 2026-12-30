//! What gets deleted, from the rules to the removal, on made-up homes.
//!
//! Keeping out of protected locations must never delete more than there would be without that.
//! The table says what was deleted before there was a guard; its lines were checked against that
//! version. Without protected locations the guard must make no difference at all, and with them
//! only a part of the same may go.

use crate::guard::{Guard, Os};
use crate::plan::{apply, make_plan, Plan, Selection};
use crate::platform::{GenericPlatform, Running};
use crate::projects::{self, Basis};
use crate::rules::{evaluate, parse_rules, Evaluation, Rule};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

struct Case {
    name: &'static str,
    /// `a/b/` is a folder, `a/b` a file, `a -> b` a link.
    tree: &'static [&'static str],
    /// `id action pattern...`; `@/` is where the tree is. Options: see [`rules`].
    rules: &'static [&'static str],
    homes: &'static [&'static str],
    /// Between plan and apply: more of `tree`, `mv a b`, or `rule` and one of `rules`.
    change: &'static [&'static str],
    planned: &'static [&'static str],
    /// Without what was in it.
    gone: &'static [&'static str],
}

const HOME: &[&str] = &["home"];
const VERSIONS: &[&str] = &["home/c/b-1/f", "home/c/b-2/f", "home/c/b-10/f"];

const fn case(name: &'static str) -> Case {
    Case {
        name,
        tree: &[],
        rules: &[],
        homes: HOME,
        change: &[],
        planned: &[],
        gone: &[],
    }
}

const CASES: &[Case] = &[
    Case {
        tree: &["home/c/a/f", "home/c/b/f", "home/d/f"],
        rules: &["r delete ~/c/*"],
        planned: &["home/c/a", "home/c/b"],
        gone: &["home/c/a", "home/c/b"],
        ..case("plain")
    },
    Case {
        tree: &["home/c/a/f", "home/c/g", "home/d/f"],
        rules: &["r delete-contents ~/c"],
        planned: &["home/c"],
        gone: &["home/c/a", "home/c/g"],
        ..case("contents")
    },
    // Homes.
    Case {
        tree: &["home/c/a/f", "abs/c/f"],
        rules: &["r delete ~/c/* @/abs/c", "s delete-contents @/abs"],
        homes: &[],
        ..case("no home, so no rule applies")
    },
    Case {
        tree: &["home/c/a/f", "abs/c/f"],
        rules: &["r delete ~/c/* @/abs/c"],
        planned: &["abs/c", "home/c/a"],
        gone: &["abs/c", "home/c/a"],
        ..case("absolute pattern")
    },
    Case {
        tree: &["abs/c/f"],
        rules: &["r delete ~/c/* @/abs/c"],
        homes: &["missing"],
        planned: &["abs/c"],
        gone: &["abs/c"],
        ..case("absolute pattern, and a home that does not exist")
    },
    Case {
        tree: &["home/c/a/f", "two/c/a/f", "abs/b-1/f", "abs/b-2/f"],
        rules: &["r delete ~/c/* @/abs/* latest"],
        homes: &["home", "two"],
        planned: &["abs/b-1"],
        gone: &["abs/b-1"],
        ..case("two homes, each with its own newest")
    },
    // The newest version.
    Case {
        tree: VERSIONS,
        rules: &["r delete ~/c/* latest"],
        planned: &["home/c/b-1", "home/c/b-2"],
        gone: &["home/c/b-1", "home/c/b-2"],
        ..case("all but the newest")
    },
    Case {
        tree: VERSIONS,
        rules: &["r delete ~/c/* latest exclude=b-10"],
        planned: &["home/c/b-1"],
        gone: &["home/c/b-1"],
        ..case("the newest is excluded before")
    },
    Case {
        tree: &["home/c/x/b-1/f", "home/c/y/b-2/f"],
        rules: &["r delete ~/c/*/* latest"],
        planned: &["home/c/x/b-1"],
        gone: &["home/c/x/b-1"],
        ..case("the newest across folders")
    },
    Case {
        tree: &["home/c/b-1/f", "home/c/b-2 -> home/e", "home/e/f"],
        rules: &["r delete ~/c/* latest"],
        planned: &["home/c/b-1"],
        gone: &["home/c/b-1"],
        ..case("the newest is a link")
    },
    Case {
        tree: VERSIONS,
        rules: &["k keep ~/c/* latest", "r delete ~/c/*"],
        planned: &["home/c/b-10"],
        gone: &["home/c/b-10"],
        ..case("a keep rule that leaves out the newest")
    },
    Case {
        tree: &["home/c/b-1/f", "home/c/b-2/f"],
        rules: &["k keep ~/c/* latest", "r delete-contents ~/c"],
        planned: &["home/c"],
        gone: &["home/c/b-2"],
        ..case("a keep rule that leaves out the newest, in contents")
    },
    Case {
        tree: &["home/c/b-1/f", "home/c/b-2/f"],
        rules: &["k keep ~/c/* latest", "r delete ~/c"],
        ..case("a keep rule shields what it is in")
    },
    Case {
        tree: &["home/c/b-1/f", "home/c/b-2/f"],
        rules: &["a delete ~/c/* latest risky", "r delete ~/c/*"],
        planned: &["home/c/b-2"],
        gone: &["home/c/b-2"],
        ..case("the first rule for a path counts, if it has any")
    },
    // Keep and delete.
    Case {
        tree: &["home/c/a/f", "home/c/b/f"],
        rules: &["k keep ~/c/a", "r delete ~/c/*"],
        planned: &["home/c/b"],
        gone: &["home/c/b"],
        ..case("keep one of several")
    },
    Case {
        tree: &["home/c/a/deep/f", "home/c/a/g", "home/c/b/f"],
        rules: &["r delete-contents ~/c", "k keep ~/c/a/deep"],
        planned: &["home/c"],
        gone: &["home/c/b"],
        ..case("keep something deep inside")
    },
    Case {
        tree: &["home/c/a/deep/f", "home/c/b/f"],
        rules: &["r delete ~/c/*", "k keep ~/**/deep"],
        planned: &["home/c/b"],
        gone: &["home/c/b"],
        ..case("keep at any depth")
    },
    Case {
        tree: &["home/c/a/f"],
        rules: &["k keep ~/c", "r delete ~/c/a"],
        planned: &["home/c/a"],
        gone: &["home/c/a"],
        ..case("keep does not reach into folders")
    },
    // Links.
    Case {
        tree: &["home/c/a -> home/e", "home/c/b/f", "home/e/f"],
        rules: &["r delete ~/c/*"],
        planned: &["home/c/a", "home/c/b"],
        gone: &["home/c/b"],
        ..case("links stay")
    },
    Case {
        tree: &["home/c -> home/e", "home/e/a/f", "home/e/b/f"],
        rules: &["k keep ~/c/a", "r delete ~/c/*"],
        planned: &["home/c/b"],
        gone: &["home/e/b"],
        ..case("below a link")
    },
    Case {
        tree: &["home/c/a/l -> home/e", "home/e/f"],
        rules: &["r delete ~/c/a", "s delete ~/**/f"],
        planned: &["home/c/a", "home/c/a/l/f", "home/e/f"],
        gone: &["home/c/a", "home/e/f"],
        ..case("a link inside")
    },
    // Changes after the plan.
    Case {
        tree: &["home/c/a/f", "home/c/b/f"],
        rules: &["r delete ~/c/*"],
        change: &["mv home/c/a home/old", "home/c/a/new"],
        planned: &["home/c/a", "home/c/b"],
        gone: &["home/c/b"],
        ..case("replaced")
    },
    Case {
        tree: &["home/c/a/f", "home/e/f"],
        rules: &["r delete ~/c/*"],
        change: &["mv home/c/a home/old", "home/c/a -> home/old"],
        planned: &["home/c/a"],
        ..case("replaced by a link")
    },
    Case {
        tree: VERSIONS,
        rules: &["r delete ~/c/* latest"],
        change: &["mv home/c/b-10 home/old"],
        planned: &["home/c/b-1", "home/c/b-2"],
        gone: &["home/c/b-1"],
        ..case("the newest went away")
    },
    Case {
        tree: VERSIONS,
        rules: &["r delete ~/c/* latest"],
        change: &["home/c/b-11/f"],
        planned: &["home/c/b-1", "home/c/b-2"],
        gone: &["home/c/b-1", "home/c/b-2"],
        ..case("a newer one came")
    },
    Case {
        tree: &["home/c/a/f", "home/c/b/f"],
        rules: &["r delete ~/c/*"],
        change: &["rule k keep ~/c/a/f"],
        planned: &["home/c/a", "home/c/b"],
        gone: &["home/c/b"],
        ..case("a keep rule came")
    },
    Case {
        tree: &["home/c/a/f", "home/c/b/f"],
        rules: &["r delete-contents ~/c", "k keep ~/c/*/k"],
        change: &["home/c/a/k"],
        planned: &["home/c"],
        gone: &["home/c/b"],
        ..case("something to keep came")
    },
    // Build output that was named.
    Case {
        tree: &[
            "home/code/p/Cargo.toml",
            "home/code/p/target/f",
            "home/code/q/target/f",
        ],
        planned: &["home/code/p/target"],
        gone: &["home/code/p/target"],
        ..case("project")
    },
    Case {
        tree: &["home/code/p/Cargo.toml", "home/code/p/target/f"],
        change: &["home/code/p/target/x/.git/HEAD"],
        planned: &["home/code/p/target"],
        ..case("a repository came into the build output")
    },
    Case {
        tree: &["home/code/p/Cargo.toml", "home/code/p/target/f"],
        change: &["mv home/code/p/Cargo.toml home/code/p/old"],
        planned: &["home/code/p/target"],
        ..case("no longer a project")
    },
];

fn make(d: &Path, entry: &str) {
    let parent = |p: &Path| std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    if let Some((from, to)) = entry.strip_prefix("mv ").and_then(|e| e.split_once(' ')) {
        parent(&d.join(to));
        std::fs::rename(d.join(from), d.join(to)).unwrap();
    } else if let Some((at, to)) = entry.split_once(" -> ") {
        parent(&d.join(at));
        std::os::unix::fs::symlink(d.join(to), d.join(at)).unwrap();
    } else if entry.ends_with('/') {
        std::fs::create_dir_all(d.join(entry)).unwrap();
    } else {
        parent(&d.join(entry));
        std::fs::write(d.join(entry), "x").unwrap();
    }
}

/// Options: `latest`, `risky` (it may sign out, so it is not planned), `exclude=<pattern>`.
fn rules(d: &Path, specs: &[String]) -> Vec<Rule> {
    let one = |spec: &String| {
        let mut words = spec.split(' ');
        let (id, action) = (words.next().unwrap(), words.next().unwrap());
        let (mut paths, mut more, mut risk) = (Vec::new(), String::new(), "none");
        for w in words {
            if w == "latest" {
                more.push_str("keep_latest = true\n");
            } else if w == "risky" {
                risk = "possible";
            } else if let Some(name) = w.strip_prefix("exclude=") {
                more.push_str(&format!("exclude = [\"{name}\"]\n"));
            } else {
                paths.push(w.replacen("@/", &format!("{}/", d.display()), 1));
            }
        }
        format!(
            "[[rule]]\nid = \"{id}\"\ntitle = \"t\"\npaths = {paths:?}\nkind = \"cache\"\n\
             login_risk = \"{risk}\"\nregenerable = true\naction = \"{action}\"\n{more}"
        )
    };
    let all: Vec<String> = specs.iter().map(one).collect();
    parse_rules(&all.concat(), "test").unwrap()
}

/// Everything below `d`, links not followed.
fn listing(d: &Path) -> BTreeSet<PathBuf> {
    fn add(d: &Path, dir: &Path, out: &mut BTreeSet<PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap().map(|e| e.unwrap()) {
            out.insert(e.path().strip_prefix(d).unwrap().to_path_buf());
            if e.file_type().unwrap().is_dir() {
                add(d, &e.path(), out);
            }
        }
    }
    let mut out = BTreeSet::new();
    add(d, d, &mut out);
    out
}

/// A case with everything written out, so that it can be varied.
#[derive(Clone, Debug)]
struct Run {
    tree: Vec<String>,
    rules: Vec<String>,
    homes: Vec<String>,
    change: Vec<String>,
}

impl Run {
    fn new(c: &Case) -> Self {
        let all = |v: &[&str]| v.iter().map(|s| s.to_string()).collect();
        Self {
            tree: all(c.tree),
            rules: all(c.rules),
            homes: all(c.homes),
            change: all(c.change),
        }
    }

    /// Every line, with `from` as a name in a path replaced by `to`.
    fn renamed(&self, from: &str, to: &str) -> Self {
        let line = |l: &String| {
            let words = l.split(' ').map(|w| {
                let names = w.split('/').map(|n| if n == from { to } else { n });
                names.collect::<Vec<_>>().join("/")
            });
            words.collect::<Vec<_>>().join(" ")
        };
        let all = |v: &[String]| v.iter().map(line).collect();
        Self {
            tree: all(&self.tree),
            rules: all(&self.rules),
            homes: all(&self.homes),
            change: all(&self.change),
        }
    }

    fn look(guard: &Guard, d: &Path, rules: &[Rule], homes: &[PathBuf]) -> Evaluation {
        evaluate(guard, rules, homes, &GenericPlatform, &Running::default())
            .tap_projects(guard, &d.join("home/code"))
    }

    /// What was planned, and everything that was gone afterwards.
    fn run(&self, d: &Path, os: Os) -> (BTreeSet<PathBuf>, BTreeSet<PathBuf>) {
        let _ = std::fs::remove_dir_all(d);
        std::fs::create_dir_all(d.join("home")).unwrap();
        for e in &self.tree {
            make(d, e);
        }
        let homes: Vec<PathBuf> = self.homes.iter().map(|h| d.join(h)).collect();
        // Each time as in a new process.
        let guard = || Guard::new(os, &d.join("home"), &homes, false);
        let mut specs = self.rules.clone();
        let eval = Self::look(&guard(), d, &rules(d, &specs), &homes);
        let projects = eval.candidates.iter();
        let projects = projects.filter(|c| c.rule_id.starts_with("project:"));
        let sel = Selection {
            rule_ids: rules(d, &specs).into_iter().map(|r| r.id).collect(),
            paths: projects.map(|c| c.path.clone()).collect(),
            ..Selection::default()
        };
        let mut plan = make_plan(&eval, &sel, &homes);
        for i in &mut plan.items {
            i.basis = basis(&guard(), &i.path);
        }
        let plan: Plan = serde_json::from_slice(&serde_json::to_vec(&plan).unwrap()).unwrap();

        for e in &self.change {
            match e.strip_prefix("rule ") {
                Some(rule) => specs.insert(0, rule.into()),
                None => make(d, e),
            }
        }
        let before = listing(d);
        let live = Self::look(&guard(), d, &rules(d, &specs), &homes);
        apply(&guard(), &plan, &live, &homes, true);
        assert_eq!(listing(d), before, "a dry run removes nothing");
        apply(&guard(), &plan, &live, &homes, false);
        let after = listing(d);
        let planned = plan.items.iter();
        let planned = planned.map(|i| i.path.strip_prefix(d).unwrap().to_path_buf());
        (
            planned.collect(),
            before.difference(&after).cloned().collect(),
        )
    }
}

trait TapProjects {
    fn tap_projects(self, guard: &Guard, root: &Path) -> Self;
}

impl TapProjects for Evaluation {
    /// Adds the build output below `root`, as for a plan.
    fn tap_projects(mut self, guard: &Guard, root: &Path) -> Self {
        if let Ok(scope) = guard.enter(root) {
            let mut found = projects::find(&scope, 4, 0);
            projects::judge(guard, &mut found, 0, None);
            self.candidates
                .extend(found.into_iter().map(|a| a.candidate));
        }
        self
    }
}

fn basis(guard: &Guard, artifact: &Path) -> Option<Basis> {
    let mut found = projects::find(&guard.enter(artifact.parent()?).ok()?, 0, 0);
    projects::judge(guard, &mut found, 0, None);
    let a = found.iter().find(|a| a.candidate.path == artifact)?;
    Some(Basis::new(a, 0))
}

fn place(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().canonicalize().unwrap();
    d.join(format!("ds-removal-{tag}-{}", std::process::id()))
}

fn paths(v: &[&str]) -> BTreeSet<PathBuf> {
    v.iter().map(PathBuf::from).collect()
}

#[test]
fn without_protected_locations_the_same_is_deleted_as_before() {
    let d = place("same");
    for c in CASES {
        for os in [Os::Other, Os::MacOs] {
            let (planned, gone) = Run::new(c).run(&d, os);
            assert_eq!(planned, paths(c.planned), "{}, planned, {os:?}", c.name);
            let top = |p: &&PathBuf| !p.parent().is_some_and(|dir| gone.contains(dir));
            let top: BTreeSet<PathBuf> = gone.iter().filter(top).cloned().collect();
            assert_eq!(top, paths(c.gone), "{}, gone, {os:?}", c.name);
        }
    }
    std::fs::remove_dir_all(&d).unwrap();
}

/// Puts protected locations everywhere in every case.
#[test]
fn with_protected_locations_only_a_part_of_that_is_deleted() {
    let d = place("part");
    let (mut less, mut some) = (0, 0);
    for c in CASES {
        let run = Run::new(c);
        let mut variants = Vec::new();
        let mut dirs = BTreeSet::new();
        for e in run.tree.iter().filter(|e| !e.contains(" -> ")) {
            let above = Path::new(e).ancestors().skip(1);
            dirs.extend(
                above
                    .filter(|a| a.components().count() > 1)
                    .map(PathBuf::from),
            );
        }
        for dir in &dirs {
            let name = dir.file_name().unwrap().to_str().unwrap();
            let dir = dir.to_str().unwrap();
            // It is a link there, from the start or from after the plan on.
            let hide = [
                format!("mv {dir} home/Documents/{name}"),
                format!("{dir} -> home/Documents/{name}"),
            ];
            let mut linked = run.clone();
            linked.tree.extend(hide.clone());
            variants.push(linked);
            let mut later = run.clone();
            if !run.change.iter().any(|c| c.starts_with("mv ")) {
                later.change.extend(hide);
                variants.push(later);
            }
            // Something in it is, also by a name with a version.
            for more in [
                "X.photoslibrary/f",
                "b-99 -> home/Documents",
                "b-0/P.tvlibrary/f",
            ] {
                let mut inside = run.clone();
                inside.tree.push("home/Documents/f".into());
                inside.tree.push(format!("{dir}/{more}"));
                variants.push(inside);
            }
            if dir.starts_with("home/") {
                variants.push(run.renamed(name, "Documents"));
                variants.push(run.renamed(name, "b-3.photoslibrary"));
            }
        }
        // The whole home is.
        let mut closed = run.clone();
        closed.homes.insert(0, "x.photoslibrary".into());
        closed.tree.push("x.photoslibrary/c/a/f".into());
        if !run.homes.is_empty() {
            variants.push(closed);
        }
        for v in variants {
            let (_, all) = v.run(&d, Os::Other);
            let (_, part) = v.run(&d, Os::MacOs);
            let more: Vec<_> = part.difference(&all).collect();
            assert!(more.is_empty(), "{}: {more:?} in {v:#?}", c.name);
            for p in &part {
                let p = p.to_str().unwrap();
                let protected = p.starts_with("home/Documents") || p.contains("library");
                assert!(!protected, "{}: {p} in {v:#?}", c.name);
            }
            less += usize::from(part.len() < all.len());
            some += usize::from(!part.is_empty());
        }
    }
    // The variants do put something in the way, but not always everything.
    assert!(less > 50 && some > 50, "{less} {some}");
    std::fs::remove_dir_all(&d).unwrap();
}

/// Having no home and having one that is off limits are different things.
#[test]
fn absolute_patterns_also_apply_when_the_only_home_is_off_limits() {
    let d = place("closed");
    let run = Run {
        tree: vec!["x.photoslibrary/c/a/f".into(), "abs/c/f".into()],
        rules: vec!["r delete ~/c/* @/abs/c".into()],
        homes: vec!["x.photoslibrary".into()],
        change: vec![],
    };
    let (planned, _) = run.run(&d, Os::MacOs);
    assert_eq!(planned, paths(&["abs/c"]));
    std::fs::remove_dir_all(&d).unwrap();
}
