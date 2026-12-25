# Worktrees and symmetric GC

Worktree management pairs every linked Git worktree with an isolated NVMe `CARGO_TARGET_DIR` lease and reaps both symmetrically only when the submission lineage reaches terminal landed (and live deploy for Plane 2 repos), the working tree is clean, `HEAD` matches the landed SHA, and zero live processes hold open `cwd` or `fd` references. Cache GC in `src/gc.rs` enforces a strict hex-64 boundary inside `cache/targets/<repo>/` and ignores sibling directories outside `cache/targets/`.

## Sub-features

- `wt-create-pair` creates a linked worktree under `<repo>-wt/<slug>` paired with an isolated target directory under `LOCAL_CI_BUILD_TARGETS_DIR/<repo>/<lease_id>`.
- `wt-list-ro` lists tracked leases and directory presence read-only without emitting outbox events.
- `wt-cancel-retain` guarantees cancelled submissions and leases are never auto-reaped by `wt gc`.
- `wt-dirty-and-followup-guard` retains worktrees with untracked/dirty files (`retained_dirty`) or unsubmitted follow-up commits (`head_diverged_from_terminal_sha`).
- `wt-live-deploy-gate` retains clean landed worktrees on Plane 2 repos until `deploy_state == "live"`, then reaps both worktree and target dir symmetrically.
- `wt-explicit-rm` removes a clean idle worktree and its paired target dir via `wt rm`.
- `wt-cache-boundary` requires every child of `/var/lib/local-ci/cache/targets/<repo>/` to be a 64-character lowercase hex directory (`src/gc.rs`). It fails closed on foreign entries and leaves sibling scratch outside `targets/` untouched.

## How to get to it (user POV)

- Run `local-ci wt new <slug> --repo <repo> [--task <id>] [--base <ref>] --json`.
- Run `local-ci wt list [--repo <repo>] --json`.
- Run `local-ci wt gc [--repo <repo>] [--dry-run] --json`.
- Run `local-ci wt rm <slug> --repo <repo> [--force] --json`.
- Run `local-ci gc --repo <repo> [--dry-run] --json` or `local-ci gc --all [--dry-run] --json` to validate and prune hex-64 entries under `cache/targets/<repo>/`.

## Driving it with local-ci

Preconditions:

- The isolated scratch daemon is healthy (`Doctor` passed) and `LOCAL_CI_BUILD_TARGETS_DIR` points to `$SCRATCH/build-targets`.
- No existing worktree named `verify-wt` exists in `acme-widget`.

- **Create paired worktree and target lease.** Run `"$BIN" wt new verify-wt --repo acme-widget --task task-wt --json >"$EVIDENCE_DIR/wt-new.json"`. Exit code `0` returns `"ok": true`, `"branch": "task-wt-verify-wt"`, an existing `lease.worktree_path` under `$SCRATCH/repos/acme-widget-wt/verify-wt`, and an existing `lease.target_dir` under `$SCRATCH/build-targets/acme-widget/`.
- **Confirm via read-only list.** Run `"$BIN" wt list --repo acme-widget --json >"$EVIDENCE_DIR/wt-list-active.json"`. The `verify-wt` lease shows `"state": "active"`, `"worktree_exists": true`, and `"target_exists": true`.
- **Dry-run GC keeps active lease.** Run `"$BIN" wt gc --repo acme-widget --dry-run --json >"$EVIDENCE_DIR/wt-gc-dry.json"`. The lease appears under `"retained"` with `"reason": "no_terminal_sha"`, and both directories still exist on disk.
- **Explicit removal cleans both paths.** Run `"$BIN" wt rm verify-wt --repo acme-widget --json >"$EVIDENCE_DIR/wt-rm.json"` and re-read `"$BIN" wt list --repo acme-widget --json >"$EVIDENCE_DIR/wt-list-reaped.json"`. Both the worktree path and target directory are deleted, and the lease state transitions to `"reaped"`.
- **Full terminal-lineage GC matrix.** Run `CARGO_TARGET_DIR="$TARGET_DIR" cargo test --locked --test verify_architecture_properties conveyor_auto_supersede_cancel_safety_and_terminal_lineage_gc >"$EVIDENCE_DIR/wt-gc-matrix.txt"`. Exit code `0` proves cancel retention, dirty protection, unsubmitted follow-up commit protection, `deploy_not_live` gating, and clean post-live symmetric reaping.
- **Cache-boundary separation proof.** Run `CARGO_TARGET_DIR="$TARGET_DIR" cargo test --locked --test verify_architecture_properties gc_cache_boundary_rejects_non_hex64_and_ignores_sibling_dirs >"$EVIDENCE_DIR/wt-cache-boundary.txt"`. Exit code `0` proves `gc::recover`, `gc::prune_with_keep`, and `gc::prune_all` fail closed on non-hex-64 directories, uppercase hex names, or stray files inside `cache/targets/<repo>/` while leaving sibling directories outside `cache/targets/` (such as `cache/plane2-shadow/`) untouched.

## Gotchas

- `wt rm` refuses to remove a worktree if any live process (including your current shell) has `cwd` or an open file descriptor inside it. Change directories out of the worktree before running `wt rm` or `wt gc`.
- Never run `wt new` without setting `LOCAL_CI_BUILD_TARGETS_DIR` inside `$SCRATCH` during verification, or leases will create folders under `/home/mike/Work/Code/build-targets`.
- Stale `.ephemeral/*` directories are swept only when their recorded `(pid, boot_id)` owner is dead. Active ephemeral checkouts owned by a running process are left untouched.
- External and Plane 2 scratch directories must live outside `/var/lib/local-ci/cache/targets/<repo>/`. Any non-hex-64 entry placed inside `targets/<repo>/` triggers fail-closed errors in `src/gc.rs` during daemon recovery and cache pruning.
