# Plane 2 coalesced release

Plane 2 coalesces landed commits into isolated release cycles, protects production with footprint-scoped release breakers, requires cryptographic authorization before cutover, and runs release hooks inside `local-ci-release.slice` without static resource caps.

## Sub-features

- `p2-release-status` inspects active and historical releases and active breakers read-only.
- `p2-release-controls` cancels an in-flight release or rolls back a live release to `deployed_from_sha`.
- `p2-release-breaker` trips a culprit footprint fence with `land breaker trip` and lists fences with `land breaker list`.
- `p2-verify-release` rejects any SHA lacking either a passed Landed Ed25519 receipt or an unexpired exact-SHA `V-04-BREAK-GLASS` exception.
- `p2-release-slice` wraps Plane 2 publish hooks in `systemd-run --user --scope --quiet --slice=local-ci-release.slice --` with zero `-p` or `--property` static caps, matching Plane 1 `local-ci-land.slice` isolation.

## How to get to it (user POV)

- Run `local-ci release status [--repo <repo>] [--release-id <id>] --json`.
- Run `local-ci release cancel --release-id <id> --reason <text> --json` or `local-ci release rollback --repo <repo> [--release-id <id>] --json`.
- Run `local-ci land breaker trip --repo <repo> --culprit-sha <sha> --footprint <path> --reason <text> --json` and `local-ci land breaker list --repo <repo> --json`.
- Run `local-ci verify-release --repo <repo> --sha <sha> --json`.

## Driving it with local-ci

Preconditions:

- The isolated scratch daemon is healthy (`Doctor` passed) and `acme-widget` is registered.
- `$HEAD_SHA` is the full 40-char lowercase `HEAD` SHA of `acme-widget`.

- **Read-only release status.** Run `"$BIN" release status --repo acme-widget --json >"$EVIDENCE_DIR/p2-release-status.json"`. Exit code `0` returns `"ok": true`, `"releases": []`, `"latest_live": null`, and `"breakers": []`.
- **Trip and inspect a breaker.** Run `"$BIN" land breaker trip --repo acme-widget --culprit-sha "$HEAD_SHA" --footprint "src/billing/" --reason "regression smoke" --json >"$EVIDENCE_DIR/p2-breaker-trip.json"`, then confirm via `"$BIN" land breaker list --repo acme-widget --json >"$EVIDENCE_DIR/p2-breaker-list.json"` and `"$BIN" land status --repo acme-widget --json >"$EVIDENCE_DIR/p2-land-blocked.json"`. The active breaker appears in both `land breaker list` and the top-level `"blocked"` array of `land status`.
- **Fail-closed release verification.** Run `"$BIN" verify-release --repo acme-widget --sha "$HEAD_SHA" --json >"$EVIDENCE_DIR/p2-verify-denied.json" || true`. The command exits non-zero because `$HEAD_SHA` has neither a signed passed Landed receipt nor a valid `V-04-BREAK-GLASS` exception.
- **Plane 2 slice isolation proof.** Run `CARGO_TARGET_DIR="$TARGET_DIR" cargo test --locked --test verify_architecture_properties plane2_slice_isolation_without_static_caps >"$EVIDENCE_DIR/p2-slice-test.txt"`. Exit code `0` proves `plane2_slice_argv` wraps release commands in `local-ci-release.slice` with zero `CPUQuota`, `MemoryHigh`, or job-count flags.
- **Full Plane 2 cutover and rollback suite.** Run `CARGO_TARGET_DIR="$TARGET_DIR" cargo test --locked --test planes_cutover >"$EVIDENCE_DIR/p2-planes-cutover.txt"`. Exit code `0` proves coalesced release transitions, auto-revert, breaker fencing, and rollback against real isolated engines.

## Gotchas

- `land breaker list` returns only active breakers by default. Pass `--all` when verifying cleared breakers after a fix release reaches `live`.
- `verify-release` never falls back to a `review`-scoped receipt or a `failed` receipt. Only a verified `landed` `passed` receipt or an unexpired exact-SHA `V-04-BREAK-GLASS` exception passes.
- Setting `LOCAL_CI_NO_SYSTEMD_RUN=1` bypasses `systemd-run` when testing in containers without a user systemd bus. Do not leave that variable exported when testing slice execution on the workstation.
- Keep Plane 2 shadow or release scratch directories outside `/var/lib/local-ci/cache/targets/<repo>/` (for example in a sibling directory such as `/var/lib/local-ci/cache/plane2-shadow/`). `src/gc.rs` enforces hex-64 entries inside `targets/<repo>/` and fails closed on foreign directories.
