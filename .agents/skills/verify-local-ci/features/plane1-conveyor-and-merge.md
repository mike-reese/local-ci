# Plane 1 conveyor and merge

Plane 1 merges disjoint branches into unsigned candidate trees without touching worktrees or refs, accepts branch revisions onto a serialized conveyor belt, auto-supersedes older revisions for the same task and branch, and streams state changes over the push bus.

## Sub-features

- `p1-merge-disjoint` builds a clean merged tree via bare `git merge-tree` without creating worktrees or mutating refs or the index.
- `p1-merge-move-overlap` refuses blind merges when `--ours-move` or `--theirs-move` overlaps a sibling edit on the other branch.
- `p1-merge-fail-closed` routes `.sql`, `.md`, and `.tsv` conflicts to neutral integration even with external `--drivers`.
- `p1-conveyor-supersede` auto-supersedes a queued revision when a newer commit is submitted for the same `(task_id, branch)`.
- `p1-conveyor-cancel-pause` cancels submissions without reaping worktrees and pauses or resumes repo progression.
- `p1-push-events` wakes `wait-events` and `subscribe` subscribers over the AF_UNIX push bus without polling.

## How to get to it (user POV)

- Run `local-ci merge-tree --repo <path> --base <oid> --ours <oid> --theirs <oid> --json` from any terminal.
- Run `local-ci land submit --repo <wt> --task <id> --json` from a feature worktree.
- Run `local-ci land status --repo <repo> --json`, `local-ci land cancel <sub-id> --json`, `local-ci land pause --repo <repo> --json`, and `local-ci land resume --repo <repo> --json`.
- Run `local-ci wait-events --since-seq <n> --timeout-ms <ms> --json` or `local-ci subscribe --since-seq <n>`.

## Driving it with local-ci

Preconditions:

- The isolated scratch daemon is healthy (`Doctor` passed) and `acme-widget` has an initial commit on `main`.
- `LOCAL_CI_DATA_DIR`, `LOCAL_CI_ETC_DIR`, `LOCAL_CI_SOCKET`, `LOCAL_CI_BUILD_TARGETS_DIR`, and `LOCAL_CI_BIN` point to `$SCRATCH`.

- **Disjoint merge-tree.** Create two disjoint branches `ours` and `theirs` from `$BASE`, record `git -C "$SYNTH" show-ref` and `git -C "$SYNTH" worktree list --porcelain`, then run `"$BIN" merge-tree --repo "$SYNTH" --base "$BASE" --ours "$OURS" --theirs "$THEIRS" --json >"$EVIDENCE_DIR/p1-merge-disjoint.json"`. Exit code `0` returns `"route": "text"`, `"signed": false`, and a 40-char `"tree"` OID while refs, `HEAD`, index, and worktrees stay identical.
- **Structural move safety.** Create a branch editing `old/sibling.txt` and run `"$BIN" merge-tree --repo "$SYNTH" --base "$BASE" --ours "$OURS" --theirs "$THEIRS_OLD" --ours-move old/ new/ --json >"$EVIDENCE_DIR/p1-merge-move.json"`. Exit code `1` returns `"route": "neutral"`, `"tree": null`, `"reason": "structural move overlap"`, and lists `old/sibling.txt` in `"paths"`.
- **Fail-closed extensions.** Create conflicting commits touching `schema.sql`, `notes.md`, and `metrics.tsv`, then run `"$BIN" merge-tree --repo "$SYNTH" --base "$BASE" --ours "$C_OURS" --theirs "$C_THEIRS" --json`. Each exits `1` with `"route": "neutral"` and `"tree": null`.
- **Pause and auto-supersede.** Pause progression with `"$BIN" land pause --repo acme-widget --reason "verify supersede" --json`, create a worktree with `"$BIN" wt new feat-sup --repo acme-widget --task task-1 --json`, commit rev A, and run `"$BIN" land submit --repo "$WT_PATH" --task task-1 --json >"$EVIDENCE_DIR/p1-sub-a.json"`. Commit rev B on the same branch and submit again into `"$EVIDENCE_DIR/p1-sub-b.json"`. The second response sets `"superseded_id"` to rev A's `submission_id`, and `"$BIN" land status --repo acme-widget --json` shows rev A in `"recent"` with `"state": "superseded"` and rev B in `"active"`.
- **Cancel preservation.** Run `"$BIN" land cancel "$SUB_B_ID" --reason "operator stop" --json >"$EVIDENCE_DIR/p1-cancel.json"` and resume with `"$BIN" land resume --repo acme-widget --json`. The cancel response reports `"state": "cancelled"`, `"worktree_preserved": true`, and `"commits_preserved": true`, and `$WT_PATH` remains on disk.
- **Push bus delivery.** Run `"$BIN" wait-events --since-seq 0 --timeout-ms 2000 --json >"$EVIDENCE_DIR/p1-events.json"`. Exit code `0` returns the outbox events emitted by the submit, pause, and cancel transitions.
- **Automated property check.** Run `CARGO_TARGET_DIR="$TARGET_DIR" cargo test --locked --test verify_architecture_properties disjoint_merge_tree_structural_move_and_fail_closed_conflicts`. Exit code `0` confirms all three merge-tree safety properties.

## Gotchas

- `merge-tree` requires full 40-char lowercase commit OIDs and a unique merge base. Branch names and short SHAs exit `2`.
- Passing `--drivers` inside the target repository or its `.git` directory is rejected. Keep driver policies and helper binaries outside the checkout.
- If the repository is not paused during a manual auto-supersede test, the conveyor loop may advance rev A before rev B is submitted. Pause first when testing queued-state supersession through a live daemon.
