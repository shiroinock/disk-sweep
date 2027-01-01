# disk-sweep

Disk cleanup built for AI agents and the humans who approve them.

[日本語](README.ja.md)

Most cleaners are built for a person clicking through a UI. `disk-sweep` is built for an agent (Claude Code, Codex, an MCP client) working *with* a person:

- **JSON everywhere**, with human-readable sizes alongside raw bytes.
- **Sign-in aware.** Every candidate carries a `login_risk`. Browser profiles, Playwright / DevTools MCP profiles and keychains are explicitly protected, even when they live under `Caches`.
- **Knows what is still useful.** Every candidate gets an `outlook`: `keep`, `delete` or `ask`, with the reason and what happens after deleting it, in one line each.
- **Running-app aware.** Caches of open apps are reported as `blocked_running` instead of being deleted under the app's feet (macOS uses NSWorkspace bundle IDs).
- **Does not set off macOS permission dialogs.** Folders that macOS protects are neither opened nor listed unless you ask for it. [They are reported as not measured.](#protected-locations-on-macos)
- **Honest about what it cannot see.** `overview` compares the volume's used space with what it measured and lists every unreadable location with the reason (Unix permissions vs. macOS privacy/TCC) and what the *human* can do. Agents are told never to ask for passwords.
- **Plan, then apply.** Agents write a plan file; applying re-evaluates every item against live rules and skips anything that changed. The MCP server cannot delete unless started with `--allow-apply`.
- **Fast repeat scans.** A persistent index stores per-directory totals. On macOS, FSEvents history tells the next scan exactly which directories changed, so a full-disk rescan drops from about a minute to a few seconds. Elsewhere, unchanged directory mtimes skip per-file stats.
- **Multi-user.** Under `sudo`, `--all-users` evaluates every account's home (on macOS together with `--include-protected`).

## Install

### Let your agent do it

Paste this into Claude Code, Codex or any agent with a shell:

> Install disk-sweep with `curl -fsSL https://raw.githubusercontent.com/shiroinock/disk-sweep/main/install.sh | sh -s -- --setup`, then run `disk-sweep doctor --human` and tell me what it reports.

The installer is non-interactive, needs no sudo, verifies checksums, falls back to `cargo install` when no prebuilt binary fits, and ends with one JSON line (`ok`, `path`, `version`, `on_path`). `--setup` then runs `disk-sweep setup --yes`.

### By hand

```sh
curl -fsSL https://raw.githubusercontent.com/shiroinock/disk-sweep/main/install.sh | sh   # prebuilt binary to ~/.local/bin
cargo install --locked --git https://github.com/shiroinock/disk-sweep disk-sweep          # or from source
```

### Hook it into your agents

```sh
disk-sweep setup          # dry run: shows what would change for each detected agent
disk-sweep setup --yes    # apply
disk-sweep doctor         # verify; `--uninstall` on setup reverses everything
```

| agent | skill | MCP server |
|---|---|---|
| Claude Code | `~/.claude/skills/disk-sweep/` | `claude mcp add --scope user ...` |
| Codex | `~/.codex/skills/disk-sweep/` | `codex mcp add ...` |
| Claude Desktop | (upload in the app) | `claude_desktop_config.json` |
| Cursor | – | `~/.cursor/mcp.json` |

Config files are backed up to `*.disk-sweep-backup` before they change, and the MCP entry uses the binary's absolute path so GUI apps without your shell PATH can start it.

**Claude Code plugin** (skill and MCP server in one step; the binary still has to be installed):

```
/plugin install disk-sweep --marketplace shiroinock/disk-sweep
```

Other agents that use the shared skills folder: `npx skills add shiroinock/disk-sweep`.

### Nix

```sh
nix run github:shiroinock/disk-sweep -- overview --human   # try without installing
nix profile install github:shiroinock/disk-sweep           # install
nix develop                                                 # dev shell with cargo, clippy, rustfmt, rust-analyzer
```

The flake builds for `aarch64-darwin`, `x86_64-linux` and `aarch64-linux` (nixpkgs dropped `x86_64-darwin`; Intel Macs can use the release binaries). When installed through Nix, `disk-sweep setup` records the stable profile path rather than the `/nix/store` path in agent configs. Set `XDG_CACHE_HOME` to move the scan index.

The macOS layer is the default `macos` feature; on other platforms a portable implementation is used.

## Use

```sh
disk-sweep overview --depth 1 --human     # where is the space, and what couldn't be measured?
disk-sweep scan ~/Library --depth 2       # size tree + largest files (indexed)
disk-sweep overview --max-seconds 60      # stop there; totals marked `incomplete` are lower bounds and not indexed
disk-sweep candidates --human             # known caches, build outputs, VM images, protected profiles
disk-sweep projects ~/code --min-idle-days 30   # node_modules / target / .venv in idle projects
disk-sweep projects ~/code --merged-only        # only worktrees whose branch is already merged
disk-sweep projects ~/code --ask-host           # also ask GitHub: archived? pull request over?
disk-sweep plan --projects ~/code --project-merged-only --rule project:rust:target
disk-sweep plan --rule npm-cache --rule xcode-derived-data
disk-sweep apply --plan /tmp/disk-sweep-123.plan.json        # dry run
disk-sweep apply --plan /tmp/disk-sweep-123.plan.json --yes  # delete
```

`--merged-only` suits worktree-per-task workflows, where age says little about whether a checkout is finished. It keeps anything it cannot prove finished: uncommitted or untracked files, unmerged branches, branches nothing was committed on, detached HEADs, long-lived branches such as `develop` or `release/*`, repositories with submodules, and untracked projects. Git LFS and other content filters are not run, so a checkout whose filtered files were touched is kept as `filters_not_run`. `excluded` lists what was kept and why. It recognises merge commits only, so squash- and rebase-merged branches count as unmerged, and it reads local refs, so run `git fetch` first. The default branch is the one `origin/HEAD` names; without it everything is `unknown` until you run `git remote set-head origin -a`. Checkouts with files marked `assume-unchanged` or `skip-worktree` are also `unknown`. `apply` checks again before deleting. Needs git 2.31 or later.

A `target` that cargo is compiling into, and any artifact directory that a running program was started from, is reported as `blocked_running`. Programs run by an interpreter outside it, such as a Node dev server using `node_modules`, are not detected.

### Keep, delete or ask

Being rebuildable is not reason enough to delete something you will need tomorrow. Each candidate has an `outlook` with `verdict`, `why` and `if_deleted`, in the CLI's JSON and over MCP alike:

| | `keep` | `delete` | `ask` |
|---|---|---|---|
| caches (npm, Go, uv, ...) | a file in it was read, written or linked in the last 30 days | not used for 30 days, or leftovers such as old update packages | cannot be rebuilt, may sign you out, its last use is unknown, part of it cannot be read, it is a symbolic link, or another file system is mounted inside |
| build artifacts | in use, uncommitted or unpushed work, an open pull request, or used in the last 30 days | clean and pushed, and also merged, archived, its pull request over, or not used for 30 days | old, but outside git, without a remote, or git or the host cannot tell; or part of it cannot be read, has another file system mounted inside, or holds a git repository or files that git tracks or does not ignore |

- `plan` without `--rule` or `--path` takes only `delete`. `--rule` with a cache takes it whatever its outlook; with a `project:...` rule it narrows the choice to that kind, still only `delete`. `--path` takes exactly what you name, however recent. `excluded` lists what was left out and why. Running apps, protected paths and sign-in risk are checked as before, whatever the outlook says.
- `apply` works out each outlook again and skips, with the reason, whatever is no longer `delete`: a cache in use again, a checkout with new work, a removed remote, or anything git cannot tell any more. Build artifacts that were used, or that had something moved into them, after the plan was made are skipped too, even if the work they belong to is finished.
- `apply` always skips a location that is a symbolic link, or that has another file system mounted inside, however it was chosen: deleting would reach what was not measured. The same goes for a build artifact with a git repository inside (a `.git` folder or file, as in CMake's `build/_deps` or SwiftPM's `.build/checkouts`): it may hold uncommitted work. If you are sure, delete those by hand.
- Otherwise what you named with `--path` is deleted whatever its outlook, with two exceptions. `apply` skips it if its checkout has gained uncommitted or unpushed work since the plan was made, or if the files inside it that git tracks or does not ignore are no longer the same; also if git can no longer tell. Work that was there when you named it does not stop it.
- `--min-idle-days` / `--project-min-idle-days` choose which projects are looked at. They do not lower the 30 days after which something counts as unused; a larger number raises them. They go by `idle_days`, the days since the project changed. Its build output may have been used since (`artifact_unused_days`), and the lower of the two counts.
- `status.state` `unblocked` only means that none of the other states (`blocked_running`, `protected`, `unreadable`) was found. `apply` may still refuse it, for the reasons above. Whether to delete is the verdict. In `summary`, `by_outlook.delete` is what is advised to delete; `rebuildable_unblocked` (`candidates`) and `unblocked` (`projects`) also count what is to be kept.
- On file systems that do not record reads (`noatime`), a cache that is only read looks unused.
- `projects` also reports `local_folders`: projects without a remote whose files have not changed for 30 days. They may be the only copy, so they are always `ask` and cannot be planned.

`--ask-host` (`--project-ask-host` for `plan`) asks whether the repository is archived and whether the branch's pull request is open, merged or closed. It is off by default because it uses the network and your [`gh`](https://cli.github.com) sign-in. Only github.com is asked. A remote can name any host, and `gh` may send some of them your stored token, so nothing is sent to other hosts, including GitHub Enterprise: they are `unknown`. `GH_ENTERPRISE_TOKEN` and `GITHUB_ENTERPRISE_TOKEN` are not passed to `gh`.

It looks for pull requests under the branch's own name, the name it follows, and any remote branch at the same commit, in the repositories they were pushed to. An open one means `keep`, also for branches such as `develop`. A pull request counts as over only if the checkout is at its last commit, which also recognises squash merges. Without a certain answer (no `gh`, no sign-in or access, a remote outside github.com, a fork whose pull requests may be elsewhere, a commit that is on the remote under too many names) it says `unknown`, and age alone no longer leads to `delete`. `apply` does not ask again: the answer counts as long as the same commit and branch are checked out.

### Protected locations on macOS

macOS asks "... would like to access ..." when a program opens certain folders. The permission goes to the *app* that runs disk-sweep, such as your terminal, and so to everything else started from it, AI agents included. So disk-sweep stops at the name of these locations, in every command and over MCP:

| | |
|---|---|
| your folders | `~/Desktop`, `~/Documents`, `~/Downloads`, iCloud Drive (`~/Library/Mobile Documents`), `~/Library/CloudStorage`, `~/.Trash` |
| media | photo, music and TV libraries (`*.photoslibrary`, `*.musiclibrary`, `*.tvlibrary`, ...), `~/Music`, `~/Movies` |
| data of other apps | `~/Library/Containers`, `~/Library/Group Containers`, browsers and some other apps in `~/Library/Application Support` |
| personal data | contacts, call history, calendars, reminders, mail, messages, Safari, Home, health and watch data, iPhone backups, TCC, ... |
| disks | everything under `/Volumes`, network disks, Time Machine backups |
| other users | their homes |

The full list, with the reasons, is in [`guard.rs`](crates/sweep-core/src/guard.rs). Other spellings, links, and the same folders under `/System/Volumes/Data` count too.

- What was left out is in `not_measured` (`count` and `places`), and `--human` prints it. Totals are then lower bounds (`summary.at_least`).
- `scan ~/Documents`, or any other command given such a location, refuses and says why.
- Rules for such locations, such as Docker Desktop's disk image, are listed there as well instead of among the candidates. Whether there is anything is not known. `apply` skips them, also if the plan was made with them, and never deletes a folder that contains one.
- git is not asked about a checkout if its repository or its settings lead to such a location, for instance because the repository of a worktree is in `~/Documents`. Its state is then `unknown`, and `apply` leaves its build output alone, also what you named with `--path`.
- If applying a plan needs `--include-protected`, `apply_command` has it.

If you do want them measured, add `--include-protected` (MCP: `include_protected`, which agents are told to set only when you explicitly ask). Expect dialogs, and remember who gets the permission. macOS 27 refuses some of these without asking. Other systems have no such locations, and nothing changes there.

### As an MCP server

```json
{ "mcpServers": { "disk-sweep": { "command": "disk-sweep", "args": ["mcp"] } } }
```

Tools: `overview`, `scan`, `candidates`, `projects`, `make_plan`, `apply_plan`, `doctor`, `rules`. `disk-sweep setup` writes this entry for you.

### As a skill

`disk-sweep setup --yes` installs it, or `disk-sweep skill` prints it so you can place it anywhere.

## Rules

Rule packs are TOML files in [`rules/`](rules), embedded at build time. Add your own in `~/.config/disk-sweep/rules/`.

```toml
[[rule]]
id = "chrome-cache"
title = "Google Chrome cache"
paths = ["~/Library/Caches/Google/Chrome", "~/.cache/google-chrome"]
kind = "cache"              # cache | package-cache | build-artifact | vm-image | media | profile | app-data
login_risk = "none"         # none | possible | high
regenerable = true
action = "delete-contents"  # delete | delete-contents | keep
blocked_by_apps = ["com.google.Chrome"]
note = "Cookies are in the profile, so this does not sign you out."
```

`reuse = "unlikely"` marks leftovers that are not worth keeping even when recent. `keep_latest = true` keeps the newest of versioned siblings (`chromium-1179`, `chromium-1194` → keeps 1194). `keep` rules protect paths even inside a `delete-contents` target.

## Layout

| crate | role |
|---|---|
| `sweep-core` | scanner, index, rules, project artifacts, plan/apply, `Platform` trait |
| `sweep-macos` | APFS capacity (`CapacityInUse`, important-usage), snapshots, NSWorkspace, FSEvents journal, TCC hints |
| `disk-sweep` | CLI and MCP server |

## Related tools

[Mole](https://github.com/tw93/Mole), [ncdu](https://dev.yorhel.nl/ncdu), [dua](https://github.com/Byron/dua-cli), [kondo](https://github.com/tbillington/kondo), [clean-dev-dirs](https://crates.io/crates/clean-dev-dirs), DaisyDisk, GrandPerspective. disk-sweep borrows their ideas (persistent index, project-artifact detection, largest-files view) and focuses on the agent-plus-human workflow.

## Contributing

Pull requests from branches of this repository are reviewed by Claude Code. When the review finds nothing to fix and CI passes, the PR is merged automatically. Pull requests from forks are reviewed and merged by hand.

## License

MIT OR Apache-2.0
