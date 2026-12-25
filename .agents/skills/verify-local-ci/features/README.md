# local-ci verification map

This directory is the maintained source for verifying user-facing behavior and architectural invariants of `local-ci`. Read this index before driving the coordinator, then follow each matching feature file.

## Baseline preconditions

- Build `local-ci` into a private NVMe `CARGO_TARGET_DIR` and set `LOCAL_CI_BIN` to that binary.
- Place scratch state under a disk-backed directory (`${XDG_CACHE_HOME:-$HOME/.cache}/local-ci-verify/run-$RUN_ID`), never on `tmpfs`.
- Place proof artifacts in a sibling directory (`${XDG_CACHE_HOME:-$HOME/.cache}/local-ci-verify/evidence-$RUN_ID`) outside the scratch tree.
- Set `LOCAL_CI_DATA_DIR`, `LOCAL_CI_ETC_DIR`, `LOCAL_CI_SOCKET`, and `LOCAL_CI_BUILD_TARGETS_DIR` to paths inside `$SCRATCH` so concurrent runs stay isolated.
- Seed a synthetic unrelated Git repository (`acme-widget`) with no personal or business repo identifiers.
- Run `Doctor` (`preflight --json`, `doctor --repo acme-widget --json`, `land status --repo acme-widget --json`, and `io` presence in `user@$(id -u).service/cgroup.subtree_control`) and require `ok: true` against the scratch paths.
- Never drive the workstation daemon at `/run/local-ci.sock` or `/var/lib/local-ci`.

## Driving conventions

- Start every feature recipe from the healthy isolated scratch baseline unless its preconditions add extra commits or config.
- Pass `--json` to every CLI invocation so stdout parses deterministically and diagnostics stay on stderr.
- Treat every flag and JSON key literally. Keep paths quoted.
- Check side effects through a second read-only command (`git show-ref`, `git worktree list`, `land status`, `wt list`, `release status`, or read-only SQLite queries).
- Run `Cleanup` after both passing and failing attempts, and never delete `$EVIDENCE_DIR`.

## Proof and skip reporting

- Capture both the action and the resulting observable state, not only the final line.
- CLI proof includes the invoked command, stdout JSON, stderr text, and exit code.
- Mutation proof includes a second read-only view confirming stored state and confirming zero unintended ref or worktree mutations.
- Formal proof includes the exact summary line from `verification/local-ci/verify.sh --check-broken`.
- Record the feature ID and entry point with every saved proof file.
- Report any unreachable path with the attempted command and the unmet precondition. Never mark a skipped path as verified through another entry point.

## Feature entry contract

Each feature file begins with an H1 title and one paragraph describing the user-visible behavior. It uses exactly four H2 sections in this order.

1. `Sub-features` lists short IDs with one line per behavior.
2. `How to get to it (user POV)` lists every user entry point.
3. `Driving it with local-ci` begins with `Preconditions:` and uses labeled bullets pairing each user action with an exact command and observable result.
4. `Gotchas` lists real traps that can invalidate or mislead a verification run.

Keep internal implementation trivia out of the map. Name user entry points, commands, flags, preconditions, and observable end states.

## Features

- [Plane 1 conveyor and merge](./plane1-conveyor-and-merge.md) covers disjoint bare `merge-tree`, structural move safety, fail-closed conflicts, conveyor submissions, auto-supersede, cancel, pause/resume, push events, `local-ci-land.slice` transient scopes with `--expand-environment=no`, and race-free cgroup `memory.peak` capture.
- [Plane 2 coalesced release](./plane2-coalesced-release.md) covers coalesced release lifecycle controls, release breakers, cryptographic `verify-release` gating, and `local-ci-release.slice` isolation.
- [Worktrees and symmetric GC](./worktrees-and-symmetric-gc.md) covers paired worktree and NVMe target leases, explicit removal, terminal-lineage GC, cancel retention, dirty protection, follow-up commit protection, and `cache/targets/<repo>/` hex-64 cache-boundary separation.
- [Isolation and trust boundary](./isolation-and-trust-boundary.md) covers unprivileged `bwrap --unshare-net` and `--clearenv` V-06 env invariance, `--expand-environment=no`, split `runner_binary_sha256` vs `verification_policy_sha256`, Ed25519 receipt verification, ref reconciliation, remote bypass probing, active `io` cgroup delegation, `workstation/policy/units.py` unit ownership, and break-glass rules.
- [Anti-patterns and zero caps](./anti-patterns-and-zero-caps.md) covers repo and language agnosticism, zero static caps across `src/` and slice wrappers, `MonotoneRepairTracker` termination, and zero-amplification read queries.
