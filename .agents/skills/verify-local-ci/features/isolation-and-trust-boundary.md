# Isolation and trust boundary

`local-ci` separates unprivileged `bubblewrap` build execution from Ed25519 receipt signing, strips host environment variables across `systemd-run --expand-environment=no` and `bwrap --clearenv`, tracks `runner_binary_sha256` independently from `verification_policy_sha256`, detects out-of-band `refs/heads/main` bypasses, verifies active `io` cgroup delegation and `workstation/policy/units.py` unit ownership, and enforces formal invariants across 23 TLA+ properties.

## Sub-features

- `iso-bwrap-net` runs registered workers inside unprivileged `bubblewrap` with `--unshare-net`, canonical `/tmp/ci/{src,out,target}` paths, disk-backed scratch, and closed inherited FDs.
- `iso-v06-clean-env` passes `--expand-environment=no` to `systemd-run` so systemd never interpolates host variables into child argv before `bwrap --clearenv`, keeping `XDG_RUNTIME_DIR` and `DBUS_SESSION_BUS_ADDRESS` unset inside the sandbox.
- `iso-split-digests` keeps `verification_policy_sha256` invariant when `runner_binary_sha256` changes across runner upgrades.
- `iso-ed25519-tamper` rejects any mutation to signed receipt fields (`sha`, `tree`, `verdict`, `scope`, `policy_sha256`, `runner_binary_sha256`, `verification_policy_sha256`) or signing key mismatch.
- `iso-reconcile-and-probe` detects unsigned local `refs/heads/main` advances (including `packed-refs`) via `reconcile-refs` and detached-HEAD remote pushes via `probe-remote`.
- `iso-cgroup-io-and-units` requires active `io` delegation in `/sys/fs/cgroup/user.slice/user-$(id -u).slice/user@$(id -u).service/cgroup.subtree_control` and keeps `local-ci-daemon.service` managed by `workstation/policy/units.py` with zero manual drift.
- `iso-formal-tla` proves `V-01..V-16` (`LocalCi.tla`) and `V-17..V-23` (`DeliveryPlanes.tla`) plus all embedded `Broken="V-NNx"` mutations via `everystate 0.4.1`.

## How to get to it (user POV)

- Run `local-ci preflight --json` and `local-ci preflight --receipts --json` to verify installation and receipt integrity.
- Run `local-ci doctor --repo <repo> --json` to inspect `runner_binary_sha256` and `verification_policy_sha256`.
- Run `local-ci reconcile-refs --repo <repo> --json` and `local-ci probe-remote --repo <repo> --remote origin --json`.
- Run `local-ci audit-history --data-dir <data> --etc-dir <etc> --json`.
- Inspect `/sys/fs/cgroup/user.slice/user-$(id -u).slice/user@$(id -u).service/cgroup.subtree_control` and `systemctl --user cat local-ci-daemon.service` on the workstation host.
- Run `verification/local-ci/verify.sh --check-broken --audit-verifiers`.

## Driving it with local-ci

Preconditions:

- The isolated scratch daemon is healthy (`Doctor` passed) and `everystate 0.4.1` and `jq` are installed.
- `LOCAL_CI_DATA_DIR`, `LOCAL_CI_ETC_DIR`, `LOCAL_CI_SOCKET`, and `LOCAL_CI_BIN` point to `$SCRATCH` and the built binary.

- **Inspect split digests.** Run `"$BIN" doctor --repo acme-widget --json >"$EVIDENCE_DIR/iso-doctor.json"`. Exit code `0` reports distinct 64-char hex strings for `runner_binary_sha256` and `verification_policy_sha256`.
- **Audit ledger and receipts.** Run `"$BIN" audit-history --data-dir "$LOCAL_CI_DATA_DIR" --etc-dir "$LOCAL_CI_ETC_DIR" --json >"$EVIDENCE_DIR/iso-audit.json"`. Exit code `0` confirms the isolated store and keypair pass read-only history verification.
- **Detect unsigned main advance.** Commit a new file directly on `main` in `$SYNTH` without a receipt, then run `"$BIN" reconcile-refs --repo acme-widget --json >"$EVIDENCE_DIR/iso-reconcile.json" || true`. Exit code `1` reports `"ok": false`, `"unsigned_detected": 1`, and `"status": "unsigned_main_advance"` with an enqueued Landed job ID.
- **Prove split digests and Ed25519 tamper rejection.** Run `CARGO_TARGET_DIR="$TARGET_DIR" cargo test --locked --test verify_architecture_properties split_runner_and_policy_digests_and_ed25519_trust_boundary >"$EVIDENCE_DIR/iso-trust-test.txt"`. Exit code `0` proves runner-digest independence, full payload tamper rejection, and Plane 2 authorization checks.
- **Prove V-06 clean sandbox environment.** Run `CARGO_TARGET_DIR="$TARGET_DIR" cargo test --locked --test verify_architecture_properties plane1_scope_exec_captures_memory_peak_and_preserves_bwrap_clearenv >"$EVIDENCE_DIR/iso-v06-env.txt"`. Exit code `0` confirms `--expand-environment=no` plus `bwrap --clearenv` keeps `XDG_RUNTIME_DIR` and `DBUS_SESSION_BUS_ADDRESS` unset inside the sandbox.
- **Check live host `io` cgroup delegation.** Run `cat "/sys/fs/cgroup/user.slice/user-$(id -u).slice/user@$(id -u).service/cgroup.subtree_control" >"$EVIDENCE_DIR/iso-cgroup-controllers.txt" && grep -qw io "$EVIDENCE_DIR/iso-cgroup-controllers.txt"`. Exit code `0` confirms `systemd --user` delegates `io` to `local-ci-land.slice` and `local-ci-release.slice`.
- **Check `local-ci-daemon.service` policy ownership.** Run `systemctl --user cat local-ci-daemon.service >"$EVIDENCE_DIR/iso-daemon-unit.txt"` on the host and confirm zero hand-edited overrides diverging from `workstation/policy/units.py`.
- **Prove TLA+ invariants and mutation catches.** Run `"$REPO_ROOT/verification/local-ci/verify.sh" --check-broken >"$EVIDENCE_DIR/iso-tla.txt"`. Exit code `0` reports `0 FAIL`, zero missed broken variants, and both `LocalCi` and `DeliveryPlanes` within state-space budgets.

## Gotchas

- `preflight` refuses `--config` and `--state-dir` CLI flags by design. Pass `LOCAL_CI_DATA_DIR`, `LOCAL_CI_ETC_DIR`, `LOCAL_CI_SOCKET`, and `LOCAL_CI_BIN` via environment variables instead.
- `LOCAL_CI_BIN` must resolve to the exact inode of the invoked binary (`check_installed_binary` compares `dev`/`ino` against `/proc/self/exe`), and all parent directories must be user- or root-owned without group/world write bits.
- `bwrap` tests require unprivileged user namespaces and disk-backed job storage. Running `LOCAL_CI_DATA_DIR` on `tmpfs` fails with `job scratch requires disk storage`.
- If `io` is missing from `user@$(id -u).service/cgroup.subtree_control`, the running `systemd --user` manager holds a stale controller mask. Run rootless `systemctl --user daemon-reexec` to re-enable delegation without rebooting.
- Never hand-edit `local-ci-daemon.service` on disk. Manage all unit directives, slices, and environment paths through `workstation/policy/units.py` so policy validation catches drift.
