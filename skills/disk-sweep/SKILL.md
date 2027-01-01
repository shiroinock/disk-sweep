---
name: disk-sweep
description: Free disk space safely with the disk-sweep CLI. Use when the user asks to clean up disk space, find what is using storage, clear caches, or investigate a nearly full disk. Covers measuring, explaining unreadable areas, choosing what is safe to delete (without signing the user out), and handing deletions to the human for approval.
---

# disk-sweep

`disk-sweep` prints JSON for every command. Nothing is deleted unless a plan is applied with `--yes`.

## Before you start

1. `disk-sweep --version`. If the command is missing, install it (no sudo, prints one JSON line at the end):
   `curl -fsSL https://raw.githubusercontent.com/shiroinock/disk-sweep/main/install.sh | sh`
   If the result says `"on_path":false`, call the binary by the `path` it reports.
2. `disk-sweep doctor --human` checks PATH and agent integrations, and lists `next_steps`.
   `disk-sweep setup` (dry run) / `disk-sweep setup --yes` installs this skill and the MCP server for the agents it finds.

## Workflow

1. **Measure.** `disk-sweep overview --depth 1`
   - `summary.unaccounted` is used space that could not be measured. If it is large, read `unmeasured`:
     - `reason: permission` (often another user's home): give the human `suggested_command` to run in their own terminal. Never ask for or type their password. Read the `--out` file afterwards.
     - `reason: privacy` (macOS TCC): sudo does not help. Report it. Full Disk Access would open it, but for the whole app that runs disk-sweep and everything started from it, you included: mention that if the human asks, and do not urge them to grant it.
   - `not_measured` (macOS) lists locations that macOS protects: Desktop, Documents, Downloads, photos, data of other apps, removable disks and so on. They were neither opened nor listed, so totals are lower bounds: say "at least", and name what was left out. Do not look into them with other tools instead.
     `--include-protected` measures them. Use it only when the human explicitly asked for that, after telling them that macOS will show permission dialogs and that what they allow is allowed for the app that runs disk-sweep and everything started from it.
   - `snapshots` lists APFS snapshots. `com.apple.os.update-*` on the system volume are managed by macOS; do not touch them.
   - If it takes too long, add `--max-seconds 60`. Totals marked `incomplete` are lower bounds; `scan` those directories one at a time.
2. **Drill down.** `disk-sweep scan <dir> --depth 2` for any large directory. `largest_files` lists files ≥ 50 MiB.
   Repeat scans reuse an index (FSEvents on macOS) and take seconds. Use `--refresh` if numbers look stale.
3. **List candidates.** `disk-sweep candidates --human` (add `--all-users` under sudo for every account).
   For code folders: `disk-sweep projects ~/code --min-idle-days 30`.
   For git worktrees, prefer `--merged-only` over age: it lists only clean checkouts whose branch was merged (run `git fetch` first; squash merges are not recognised). To plan them: `disk-sweep plan --projects ~/code --project-merged-only --rule project:rust:target`.
   If the human wants archived repositories or finished pull requests taken into account, add `--ask-host` (`--project-ask-host` for `plan`). It uses the network and their `gh` sign-in, so only when they asked for it, and asks only github.com. `unknown` means unknown: do not present it as safe.
4. **Decide with the human.** Start from each item's `outlook`: `verdict` is `keep` (still useful), `delete` (finished or unused) or `ask` (only the human can tell). Pass on `why` and `if_deleted`.
   `local_folders` from `projects` are old folders without a remote: the human's own data, possibly the only copy. Show them, never delete them yourself.
   `not_measured` entries with a `rule` were not looked at; whether there is anything to delete is not known.
   Only the verdict is advice. `status.state: unblocked` only means that none of the other states (`blocked_running`, `protected`, `unreadable`) was found: such items are often `keep`, and `apply` may still refuse them. Report `summary.by_outlook.delete` as what is advised to delete, not `rebuildable_unblocked` or `unblocked`. What a plan would free is its own `total`.
   `projects` has two ages: `idle_days` (the project changed; `--min-idle-days` filters on it) and `artifact_unused_days` (its build output was read, written or linked). The lower one counts.
   Then explain each group in plain words:
   - `unblocked`, `login_risk: none`, `regenerable: true`: rebuilt automatically if deleted.
   - `blocked_running`: the related app is open. Ask the human to quit it first; deleting now would not free open files.
   - `protected`: holds sign-ins (browser profiles, Playwright/DevTools MCP profiles, keychains). Never delete.
   - `regenerable: false` (VM images, simulator devices): data inside is lost. Only with an explicit yes, and mention alternatives in `note` (e.g. `docker system prune`).
   - Anything in Downloads, Documents, Desktop or project sources is the human's data: show it, never plan it.
5. **Plan.** `disk-sweep plan --rule <id> ... [--path <p> ...] [--projects <root>]`
   Default selection is every unblocked, regenerable, sign-in-safe candidate with the verdict `delete`; `excluded` says why others were left out. A `project:...` rule only narrows the choice; to take a project folder that is `ask` or `keep`, the human has to name it, then use `--path`. The result has `paths`, `total` and `apply_command`.
6. **Apply.** Show the plan list and total, get a clear yes, then either run `apply_command`, or, if it starts with `sudo` or has a `--include-protected` that the human did not ask for, give it to the human to run and say why (`next_step` does).
   `disk-sweep apply --plan <file>` without `--yes` is a dry run. Apply works out each outlook again and skips anything that is no longer `delete`, or that was used or gained work since. It never deletes a location that is a symbolic link or has another file system mounted inside, nor a build artifact with a git repository inside. Pass on the reasons in `skipped`; if the human still wants it gone, plan it again.
7. **Report** `summary.free_before` / `free_after` and anything in `skipped`.

## MCP

`disk-sweep mcp` exposes the same operations as tools (`overview`, `scan`, `candidates`, `projects`, `make_plan`, `apply_plan`, `rules`). `apply_plan` only returns a command for the human unless the server was started with `--allow-apply`. Set `include_protected` only when the human explicitly asked for it.

## Custom rules

Drop TOML rule packs in `~/.config/disk-sweep/rules/` (same format as `rules/*.toml` in the repo). Use `action = "keep"` with `login_risk = "high"` for anything that holds sign-ins.
