# Anti-patterns and zero caps

`local-ci` stays completely repository- and language-agnostic, forbids hardcoded CPU/memory/job/WIP caps or legacy broker dependencies in production code, enforces strictly monotone repair convergence, and guarantees read-only queries produce zero database or outbox write amplification.

## Sub-features

- `ap-repo-agnostic` runs declarative workflows and merges on any synthetic repository and forbids hardcoded personal or business repo names in production `src/`.
- `ap-zero-static-caps` forbids static limiters (`CPUQuota`, `MemoryHigh`, `CARGO_BUILD_JOBS=`, `BLOOD_JOBS=`, `GTM_VERIFY_NO_CACHE`, `gtm-compute-broker`, `WIP_CAP`, `sccache`) in production `src/` and forbids `-p` or `--property` overrides in `plane1_slice_argv` and `plane2_slice_argv`.
- `ap-monotone-repair` proves `MonotoneRepairTracker` terminates strictly via proper-subset shrinking (`FailSet_k ⊂ FailSet_{k-1}`), cycle detection (`StalledCycle`), and bounded attempts (`Exhausted`).
- `ap-zero-read-amplification` proves 50 repeated read-only status/list queries cause zero `events_outbox` writes and zero row deltas across every SQLite table.

## How to get to it (user POV)

- Run `local-ci direct --repo <synthetic-repo> --workflow local-ci.toml --json` on an unrelated repository without registering it.
- Run repeated `local-ci land status --repo <repo> --json`, `local-ci release status --repo <repo> --json`, and `local-ci wt list --repo <repo> --json` against an idle store and inspect `local-ci.db`.
- Run `cargo test --locked --test verify_architecture_properties` to evaluate every architectural anti-drift property across production `src/` and live temp stores.

## Driving it with local-ci

Preconditions:

- `local-ci` is compiled at `$BIN` and the synthetic repository `$SYNTH` has `local-ci.toml`.
- The isolated scratch daemon is healthy (`Doctor` passed).

- **Synthetic direct workflow.** Run `"$BIN" direct --repo "$SYNTH" --workflow local-ci.toml --json >"$EVIDENCE_DIR/ap-direct.json"`. Exit code `0` returns `"mode": "direct"`, `"signed": false`, `"ok": true`, and step timing for `Marker` with zero registry coupling.
- **Idle read zero-amplification check.** Capture the SQLite `events_outbox` count in `"$LOCAL_CI_DATA_DIR/local-ci.db"`, run 10 iterations of `"$BIN" land status --repo acme-widget --json >/dev/null` and `"$BIN" wt list --repo acme-widget --json >/dev/null`, then re-read the `events_outbox` count into `"$EVIDENCE_DIR/ap-read-delta.txt"`. Before and after counts are identical (`delta = 0`).
- **Production repo-agnosticism check.** Run `CARGO_TARGET_DIR="$TARGET_DIR" cargo test --locked --test verify_architecture_properties repo_and_language_agnostic_contract >"$EVIDENCE_DIR/ap-agnostic.txt"`. Exit code `0` confirms zero personal or business repository strings exist in production `src/` outside `#[cfg(test)]`.
- **Zero caps and monotone termination check.** Run `CARGO_TARGET_DIR="$TARGET_DIR" cargo test --locked --test verify_architecture_properties zero_hardcoded_caps_and_monotone_repair_termination >"$EVIDENCE_DIR/ap-zero-caps.txt"`. Exit code `0` confirms zero legacy limiters in production `src/` and strict subset/cycle termination in `MonotoneRepairTracker`.
- **Zero static slice property overrides.** Run `CARGO_TARGET_DIR="$TARGET_DIR" cargo test --locked --test verify_architecture_properties slice_isolation_without_static_caps >"$EVIDENCE_DIR/ap-slice-caps.txt"`. Exit code `0` confirms both `plane1_slice_argv` (`local-ci-land.slice`) and `plane2_slice_argv` (`local-ci-release.slice`) pass zero `-p`, `--property`, `CPUQuota`, `MemoryHigh`, or `IOWeight` flags.
- **50-query read-only DB property check.** Run `CARGO_TARGET_DIR="$TARGET_DIR" cargo test --locked --test verify_architecture_properties zero_amplification_idle_reads >"$EVIDENCE_DIR/ap-zero-amp.txt"`. Exit code `0` confirms zero row delta across every table in `sqlite_master` after 50 full read cycles.

## Gotchas

- Production source scans must strip `#[cfg(test)]` modules and exclude `src/engine/tests*` so legitimate test fixtures do not cause false positives while production code stays strictly clean.
- Opening `local-ci.db` with a write connection during an idle-read audit can touch `-wal`/`-shm` sidecar timestamps even with zero rows inserted. Assert SQLite row counts and `max_event_seq` rather than file mtimes.
- `local-ci direct` never signs receipts and ignores the daemon registry. Never substitute a passing `direct` result for a signed `landed` receipt.
