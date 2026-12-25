---
name: verify-local-ci
description: "Verify local-ci CLI, isolated daemon, Plane 1/2 delivery, worktree leases, trust boundaries, and TLA+ models against ADR-01..ADR-14."
---

# Verify local-ci

Use this skill to prove `local-ci` behavior end to end against a real compiled binary, an isolated user-mode daemon, real SQLite WAL state, synthetic Git repositories, the Rust architectural property suite, and the `everystate` TLA+ formal models.

## Launch

Build the binary once into a private encrypted NVMe target directory, then launch an isolated scratch coordinator on disk-backed storage. Never place `LOCAL_CI_DATA_DIR` on `tmpfs` (including `/tmp`) because `local-ci` rejects RAM-backed job scratch.

```bash
set -euo pipefail
REPO_ROOT="$(git rev-parse --show-toplevel)"
RUN_ID="${RUN_ID:-$(date +%Y%m%d-%H%M%S)-$$}"
VERIFY_BASE="${XDG_CACHE_HOME:-$HOME/.cache}/local-ci-verify"
SCRATCH="$VERIFY_BASE/run-$RUN_ID"
EVIDENCE_DIR="$VERIFY_BASE/evidence-$RUN_ID"
TARGET_DIR="${CARGO_TARGET_DIR:-/home/mike/Work/Code/build-targets/personal--local-ci/verify-$RUN_ID}"

mkdir -p "$EVIDENCE_DIR"
mkdir -p "$SCRATCH"/{etc,run,repos,build-targets}
mkdir -p "$SCRATCH"/data/{jobs,mirrors,receipts,cache/targets,cache/dependencies/cargo/registry/index,cache/dependencies/cargo/registry/cache}
chmod 700 "$SCRATCH" "$SCRATCH/etc" "$SCRATCH/run" "$SCRATCH/data" \
  "$SCRATCH/data/jobs" "$SCRATCH/data/mirrors" "$SCRATCH/data/receipts" \
  "$SCRATCH/data/cache" "$SCRATCH/data/cache/targets"

CARGO_TARGET_DIR="$TARGET_DIR" cargo build --locked --bin local-ci
BIN="$TARGET_DIR/debug/local-ci"

export LOCAL_CI_DATA_DIR="$SCRATCH/data"
export LOCAL_CI_ETC_DIR="$SCRATCH/etc"
export LOCAL_CI_SOCKET="$SCRATCH/run/local-ci.sock"
export LOCAL_CI_BUILD_TARGETS_DIR="$SCRATCH/build-targets"
export LOCAL_CI_BIN="$BIN"

"$BIN" init-key --etc "$LOCAL_CI_ETC_DIR" --json >"$EVIDENCE_DIR/init-key.json"

SYNTH="$SCRATCH/repos/acme-widget"
mkdir -p "$SYNTH"
git -C "$SYNTH" init -b main
printf '# acme-widget\n' >"$SYNTH/README.md"
cat >"$SYNTH/local-ci.toml" <<'EOF'
[[step]]
name = "Marker"
argv = ["/usr/bin/test", "-f", "README.md"]
EOF
git -C "$SYNTH" -c user.name="Acme Dev" -c user.email="dev@acme.example" add .
git -C "$SYNTH" -c user.name="Acme Dev" -c user.email="dev@acme.example" commit -m "initial commit"

cat >"$LOCAL_CI_ETC_DIR/repos.toml" <<EOF
source_root = "$SCRATCH/repos"

[repos.acme-widget]
path = "$SYNTH"
check = ["/usr/bin/true"]
EOF
chmod 600 "$LOCAL_CI_ETC_DIR/repos.toml"

"$BIN" daemon --socket "$LOCAL_CI_SOCKET" >"$SCRATCH/daemon.log" 2>&1 &
DAEMON_PID=$!
printf '%s\n' "$DAEMON_PID" >"$SCRATCH/daemon.pid"

for _ in $(seq 1 50); do
  if [ -S "$LOCAL_CI_SOCKET" ]; then
    break
  fi
  sleep 0.1
done
test -S "$LOCAL_CI_SOCKET"
```

Readiness is confirmed when `$LOCAL_CI_SOCKET` exists and `Doctor` returns `ok: true`. Always tear down the instance with the `Cleanup` section below.

## Doctor

Run this read-only check before driving any feature or whenever behavior looks unexpected. Every command must exit `0` and agree on the isolated scratch paths.

```bash
kill -0 "$(cat "$SCRATCH/daemon.pid")"
"$BIN" preflight --json | tee "$EVIDENCE_DIR/doctor-preflight.json"
"$BIN" doctor --repo acme-widget --json | tee "$EVIDENCE_DIR/doctor-repo.json"
"$BIN" land status --repo acme-widget --json | tee "$EVIDENCE_DIR/doctor-land-status.json"
USER_CGROUP_CTRL="/sys/fs/cgroup/user.slice/user-$(id -u).slice/user@$(id -u).service/cgroup.subtree_control"
cat "$USER_CGROUP_CTRL" | tee "$EVIDENCE_DIR/doctor-cgroup-controllers.txt"
grep -qw io "$USER_CGROUP_CTRL"
```

Confirm all five conditions.

1. `daemon.pid` refers to a live process we started.
2. `preflight --json` reports `"ok": true`, `"repositories": 1`, and a 64-char `runner_binary_sha256`.
3. `doctor --repo acme-widget --json` reports `"acme-widget".ok == true`, `"path"` inside `$SCRATCH/repos/acme-widget`, and non-empty `verification_policy_sha256` and `runner_binary_sha256`.
4. `land status --repo acme-widget --json` reports `"ok": true` without touching `events_outbox`.
5. `cgroup.subtree_control` under `user@$(id -u).service` contains `io` so `IOWeight` and `IOAccounting=yes` work across `local-ci-land.slice` and `local-ci-release.slice`. If `io` is missing while the parent `user-$(id -u).slice` delegates it, run rootless `systemctl --user daemon-reexec` to clear the stale `systemd --user` controller mask.

## Drive

Read [features/README.md](./features/README.md) first, then follow the recipe for each area touched by your change.

- [Plane 1 conveyor and merge](./features/plane1-conveyor-and-merge.md) covers `merge-tree`, structural moves, fail-closed conflicts, `land submit`, auto-supersede, `land cancel`, `land pause`/`resume`, push events, `local-ci-land.slice` transient scopes with `--expand-environment=no`, V-06 clean sandbox env, and race-free cgroup `memory.peak` capture.
- [Plane 2 coalesced release](./features/plane2-coalesced-release.md) covers `release status`, `release cancel`, `release rollback`, `land breaker`, `verify-release`, and `local-ci-release.slice` isolation.
- [Worktrees and symmetric GC](./features/worktrees-and-symmetric-gc.md) covers `wt new`, `wt list`, `wt rm`, `wt gc`, cancel retention, dirty protection, follow-up commit protection, live-deploy gating, and `cache/targets/<repo>/` hex-64 cache-boundary separation.
- [Isolation and trust boundary](./features/isolation-and-trust-boundary.md) covers `bwrap --unshare-net` and `--clearenv` V-06 env invariance, `--expand-environment=no`, split `runner_binary_sha256` vs `verification_policy_sha256`, Ed25519 receipt tampering, `reconcile-refs`, `probe-remote`, active `io` cgroup delegation, `workstation/policy/units.py` unit ownership, and break-glass boundaries.
- [Anti-patterns and zero caps](./features/anti-patterns-and-zero-caps.md) covers repo/language agnosticism, zero static caps in `src/` and slice wrappers, `MonotoneRepairTracker` termination, and zero-amplification read isolation.

Run the native architectural property suite and TLA+ formal suite as part of full verification.

```bash
CARGO_TARGET_DIR="$TARGET_DIR" cargo test --locked --test verify_architecture_properties \
  | tee "$EVIDENCE_DIR/verify-architecture-properties.txt"
"$REPO_ROOT/verification/local-ci/verify.sh" --check-broken \
  | tee "$EVIDENCE_DIR/formal-tla.txt"
```

When changing coordinator scheduling, sandbox isolation, receipts, or policy rotation, also pass `--audit-verifiers` to `verification/local-ci/verify.sh`.

## Evidence

Store all proof artifacts under `$EVIDENCE_DIR` (`${XDG_CACHE_HOME:-$HOME/.cache}/local-ci-verify/evidence-$RUN_ID`), completely outside `$SCRATCH`.

Follow these proof standards for every verified feature.

- Exercise real user CLI commands, real daemon IPC over `$LOCAL_CI_SOCKET`, real Git repositories, and real SQLite WAL files instead of mocking internal functions.
- Capture both the command action and the resulting state (command text, stdout, stderr, and exit code).
- Verify side effects with a second read-only view (`git show-ref`, `git worktree list --porcelain`, `local-ci land status --json`, `local-ci wt list --json`, or `sqlite3` read-only row counts).
- Verify dry-run flags (`wt gc --dry-run`) by observing untouched filesystem paths and unchanged SQLite lease states.
- Record the feature ID and entry point alongside each saved artifact in `$EVIDENCE_DIR`.

## Cleanup

Stop only the daemon PID started by this run and delete only `$SCRATCH`. Never kill processes by name (`pkill local-ci` can kill the workstation service). Never delete `$EVIDENCE_DIR`.

```bash
if [ -f "$SCRATCH/daemon.pid" ]; then
  PID="$(cat "$SCRATCH/daemon.pid")"
  if kill -0 "$PID" 2>/dev/null; then
    kill "$PID"
    for _ in $(seq 1 30); do
      kill -0 "$PID" 2>/dev/null || break
      sleep 0.1
    done
  fi
fi
rm -rf "$SCRATCH"
ls -la "$EVIDENCE_DIR"
```

Confirm `$SCRATCH` is gone and every proof file in `$EVIDENCE_DIR` remains intact.

## Helpers

`local-ci` is a pure-Rust repository. Never add Python verification scripts.

- **Architectural property suite.** `tests/verify_architecture_properties.rs` enforces ADR-01 through ADR-14 invariants on isolated temporary repos and SQLite stores. Invoke with `CARGO_TARGET_DIR="$TARGET_DIR" cargo test --locked --test verify_architecture_properties`.
- **Formal state-machine suite.** `verification/local-ci/verify.sh` checks both `LocalCi.tla` (`V-01..V-16`) and `DeliveryPlanes.tla` (`V-17..V-23`) plus every embedded `Broken="V-NNx"` mutation with `everystate 0.4.1`. Invoke with `verification/local-ci/verify.sh --check-broken` or `verification/local-ci/verify.sh --check-broken --audit-verifiers`.
- **Direct unsigned runner.** `local-ci direct` (and standalone `local-check`) executes declarative `local-ci.toml` or `local-check.toml` workflows without a daemon. Invoke with `"$BIN" direct --repo <path> --workflow local-ci.toml --json`.
