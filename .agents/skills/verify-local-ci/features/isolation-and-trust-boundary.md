# Isolation and trust boundary

`local-ci` separates unprivileged `bubblewrap` build execution from Ed25519 receipt signing, tracks `runner_binary_sha256` independently from `verification_policy_sha256`, detects out-of-band `refs/heads/main` bypasses, and enforces formal invariants across 23 TLA+ properties.

## Sub-features

- `iso-bwrap-net` runs registered workers inside unprivileged `bubblewrap` with `--unshare-net`, canonical `/tmp/ci/{src,out,target}` paths, disk-backed scratch, and closed inherited FDs.
- `iso-split-digests` keeps `verification_policy_sha256` invariant when `runner_binary_sha256` changes across runner upgrades.
- `iso-ed25519-tamper` rejects any mutation to signed receipt fields (`sha`, `tree`, `verdict`, `scope`, `policy_sha256`, `runner_binary_sha256`, `verification_policy_sha256`) or signing key mismatch.
- `iso-reconcile-and-probe` detects unsigned local `refs/heads/main` advances (including `packed-refs`) via `reconcile-refs` and detached-HEAD remote pushes via `probe-remote`.
- `iso-formal-tla` proves `V-01..V-16` (`LocalCi.tla`) and `V-17..V-23` (`DeliveryPlanes.tla`) plus all embedded `Broken="V-NNx"` mutations via `everystate 0.4.1`.

## How to get to it (user POV)

- Run `local-ci preflight --json` and `local-ci preflight --receipts --json` to verify installation and receipt integrity.
- Run `local-ci doctor --repo <repo> --json` to inspect `runner_binary_sha256` and `verification_policy_sha256`.
- Run `local-ci reconcile-refs --repo <repo> --json` and `local-ci probe-remote --repo <repo> --remote origin --json`.
- Run `local-ci audit-history --data-dir <data> --etc-dir <etc> --json`.
- Run `verification/local-ci/verify.sh --check-broken --audit-verifiers`.

## Driving it with local-ci

Preconditions:

- The isolated scratch daemon is healthy (`Doctor` passed) and `everystate 0.4.1` and `jq` are installed.
- `LOCAL_CI_DATA_DIR`, `LOCAL_CI_ETC_DIR`, `LOCAL_CI_SOCKET`, and `LOCAL_CI_BIN` point to `$SCRATCH` and the built binary.

- **Inspect split digests.** Run `"$BIN" doctor --repo acme-widget --json >"$EVIDENCE_DIR/iso-doctor.json"`. Exit code `0` reports distinct 64-char hex strings for `runner_binary_sha256` and `verification_policy_sha256`.
- **Audit ledger and receipts.** Run `"$BIN" audit-history --data-dir "$LOCAL_CI_DATA_DIR" --etc-dir "$LOCAL_CI_ETC_DIR" --json >"$EVIDENCE_DIR/iso-audit.json"`. Exit code `0` confirms the isolated store and keypair pass read-only history verification.
- **Detect unsigned main advance.** Commit a new file directly on `main` in `$SYNTH` without a receipt, then run `"$BIN" reconcile-refs --repo acme-widget --json >"$EVIDENCE_DIR/iso-reconcile.json" || true`. Exit code `1` reports `"ok": false`, `"unsigned_detected": 1`, and `"status": "unsigned_main_advance"` with an enqueued Landed job ID.
- **Prove split digests and Ed25519 tamper rejection.** Run `CARGO_TARGET_DIR="$TARGET_DIR" cargo test --locked --test verify_architecture_properties split_runner_and_policy_digests_and_ed25519_trust_boundary >"$EVIDENCE_DIR/iso-trust-test.txt"`. Exit code `0` proves runner-digest independence, full payload tamper rejection, and Plane 2 authorization checks.
- **Prove TLA+ invariants and mutation catches.** Run `"$REPO_ROOT/verification/local-ci/verify.sh" --check-broken >"$EVIDENCE_DIR/iso-tla.txt"`. Exit code `0` reports `0 FAIL`, zero missed broken variants, and both `LocalCi` and `DeliveryPlanes` within state-space budgets.

## Gotchas

- `preflight` refuses `--config` and `--state-dir` CLI flags by design. Pass `LOCAL_CI_DATA_DIR`, `LOCAL_CI_ETC_DIR`, `LOCAL_CI_SOCKET`, and `LOCAL_CI_BIN` via environment variables instead.
- `LOCAL_CI_BIN` must resolve to the exact inode of the invoked binary (`check_installed_binary` compares `dev`/`ino` against `/proc/self/exe`), and all parent directories must be user- or root-owned without group/world write bits.
- `bwrap` tests require unprivileged user namespaces and disk-backed job storage. Running `LOCAL_CI_DATA_DIR` on `tmpfs` fails with `job scratch requires disk storage`.
