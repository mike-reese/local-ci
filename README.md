# local-ci

`local-ci` is a pure-Rust local CI coordinator, unprivileged `bubblewrap` worker runner, and offline Git mirror manager. It splits build execution from receipt signing, keeps Rust and `pnpm` build caches warm across isolated jobs, seals deployment artifacts without rebuilding on deploy, and verifies its state machine against a TLA+ specification checked by `everystate`.

## Run a check in any directory

Use `local-check` to test the files on disk, including uncommitted changes. You need no registry, Git checkout, daemon, or root access. Direct checks run with your permissions and environment. Choose a trusted project and command. A direct result is unsigned and cannot authorize a deployment or replace a signed CI receipt.

From this checkout, install the standalone executable into its own directory. Add the second line to your shell profile to keep it on your path.

```sh
cargo install --locked --path . --bin local-check --root "$HOME/.local/share/local-check"
export PATH="$HOME/.local/share/local-check/bin:$PATH"
```

Run a command in the current directory or select one with `--repo`. Put the program and its arguments after `--`.

```sh
local-check -- cargo test --locked
local-check --repo /path/to/project --json -- ./scripts/check "unit tests"
```

The `local-ci` binary in this release also supports `local-ci direct` with the same arguments. To try it from this checkout, run `cargo run --locked -- direct --repo /path/to/project -- cargo test --locked`.

Both commands resolve the working directory before launch. They run only the program you specify, without shell expansion, script discovery, or a sandbox. Each invocation runs the check again. A passing check returns zero. A failing check returns the child's exit code, or 128 plus the signal number. An invalid directory, missing program, or launch error returns 2.

By default, the child writes to your terminal. With `--json`, both child streams go to stderr and stdout contains one result. The `error` field describes setup failures. For a failed test, read the child's diagnostics on stderr.

```json
{"mode":"direct","signed":false,"repo":"/path/to/project","ok":false,"exit_code":1,"signal":null,"error":null}
```

### Run a project workflow

Run `local-check --workflow local-check.toml --json` to repeat this repository's format and test steps. For another project, create an explicit TOML file with one or more uniquely named steps and a program plus its arguments in each array.

```toml
[[step]]
name = "Tests"
argv = ["cargo", "test", "--locked"]
```

Relative file names resolve under `--repo`. Review the file before running it. Every step runs with your own permissions. The runner validates the entire file first, executes steps in order and stops on the first failure. JSON includes the file's SHA-256 and each step's result and elapsed milliseconds. Later steps are marked skipped. Rerunning always reads the current files. Use the registered service for isolated builds with signed evidence.

## Build a candidate merge tree

Use full lowercase commit IDs and the unique merge base. The repository can be bare. Git writes objects without changing your refs, index, or worktree.

```sh
local-ci merge-tree --repo . --base "$base" --ours "$ours" --theirs "$theirs" --json
```

Exit 0 returns a `tree` ID and route `text` for a clean Git merge or `driver` for a resolved conflict. Exit 1 returns route `neutral`, a null tree, a reason, and any affected paths. Exit 2 indicates invalid input or a setup error. The tree is unsigned. Run verification before landing. This command cannot authorize deployment.

If a branch moves a directory, add `--ours-move old/ new/` or `--theirs-move old/ new/` for each move. Changes under the old prefix on the other branch require neutral integration even if Git reports a clean merge.

For conflicts, you can supply `--drivers /absolute/path/to/local-ci.toml`. Keep the trusted policy and programs outside the target repository. The command ignores the checkout's Git drivers and reads the policy only for conflicts.

```toml
[merge]
exclude = ["data/schema/**", "**/routes*.rs"]
mergiraf = "/usr/bin/mergiraf"

[merge.driver.example]
command = "/opt/tools/merge-example"
```

The optional Mergiraf program handles Rust, TypeScript, JSON, TOML, Python, and shell files. An explicit extension takes precedence. Directory exclusions end in `/**`. Filename exclusions match at any depth and allow one `*`. SQL, Markdown, TSV, missing stages, changed modes, and symlink conflicts always require neutral integration.

Each custom program runs with your privileges in a temporary directory with a fresh home. It receives the repository-relative path followed by absolute paths to the base, ours, and theirs files. Write only merged bytes to stdout and diagnostics to stderr. Exit 0 accepts the bytes, 1 declines, and 2 signals an error. Any failure withholds the entire tree.

## Check a candidate before landing

Pin a commit that descends from the current main tip in the registered source repository. Give each queue request a stable key. Keep the pin until the landing is recorded.

```sh
base=$(git rev-parse refs/heads/main)
candidate=$(git rev-parse topic)
pin=refs/land-queue/candidates/change-42
git update-ref "$pin" "$candidate" ""
response=$(local-ci prepare --repo . --ref "$pin" --candidate "$candidate" --base "$base" \
  --request-key change-42 --no-wait --json)
id=$(printf '%s\n' "$response" | jq -er .job_id)
```

With `--no-wait`, an accepted request returns its job ID immediately. Otherwise the CLI polls until completion or timeout. Repeat the same request after a lost reply to recover the same job and outcome, including a failed or cancelled attempt. Changing its candidate, base, pin or scheduling priority is an error. Use a new key for the next attempt. The optional `--speculative` flag queues a candidate behind required work for the same repository.

```sh
local-ci prepare-status --repo . --job-id "$id" --request-key change-42 --json
local-ci job-view --repo . --job-id "$id" --json
```

To stop this job, run `local-ci prepare-cancel --repo . --job-id "$id" --request-key change-42 --json`. Supply the original key when cancelling a keyed attempt.

`prepare-status` returns 0 for active and passed jobs, 1 for terminal failures and invalidations, and 2 for invalid requests or an unavailable coordinator. Only a verified rejection reports `rejected`. Infrastructure failures and stalls carry distinct outcomes. Cancellation is acknowledged only after the worker has stopped and scratch has been removed. Retry a stopping cancellation with the same ID and key.

A landing invalidates preparations based on the previous tip or prior job. Admitting required work rechecks the running preparation in that repository. A still-current speculative job can finish. If the pin, base, policy or prior evidence changed, the scheduler marks the attempt as `stopping` and asks its own worker unit to stop. It retries a stop that races startup. The worker keeps its slot, target lease and scratch until exit. A late success cannot produce a receipt.

The scheduler checks the ledger identity and the coordinator-owned request before signalling. If it cannot verify the request, it waits for the worker to exit on its own. After a restart, recovery needs a successful stop of the verified unit or confirmation from `systemctl show` that an unidentified unit is inactive with no pending job.

The coordinator always writes a boolean `preparing` in the read-only `/tmp/ci/request.json`. Both required and speculative candidates have `preparing: true`. Ordinary landed and review jobs have `preparing: false`. Promotion leaves the original request unchanged. Workers decode an older request without the field as false. Use the marker to separate candidate cache writes. It grants no permission to publish or deploy.

Preparation runs the landed plan in the normal worker. Its private signature binds the request, prior attempt and sealed files. Ordinary status and deployment cannot use it. After publication, the coordinator checks the exact current main tip, pin, base, tree, policy, prior evidence, artifacts and signature. A match reuses the job, run and attempt and signs its unchanged payload for landing. Repeating that publication returns the same acknowledgment. A mismatch queues an ordinary build. No preparation command moves main.

## Architecture

The runtime separates trust boundaries across a root coordinator, unprivileged per-job workers, and immutable signed receipts.

- **Root coordinator (`src/engine.rs`, `src/ipc.rs`).** Listens on a Unix domain socket (`/run/local-ci.sock`), authenticates peers with `SO_PEERCRED`, serializes active jobs to at most one running job per repository, maintains a contiguous `prior_sha` to `sha` landing journal on `refs/heads/main`, and reconciles interrupted jobs on restart.
- **Unprivileged `bubblewrap` worker (`src/runner.rs`).** Runs under a dedicated unprivileged account (`local-ci` by default) and launches build steps in private user, PID, IPC and network namespaces. The worker closes inherited nonstandard descriptors before launching `bwrap` and sets `--die-with-parent`. Every job mounts to canonical paths (`/tmp/ci/src`, `/tmp/ci/out`, `/tmp/ci/target`) so Cargo, `sccache`, and test caches stay invariant across job IDs and host target keys.
- **Zero-copy read-only dependency stores (`src/runner.rs`).** Validates offline `cargo/registry/{index,cache}` and versioned `pnpm` stores against symlinks and non-regular files, then mounts them with `--ro-bind`. Unpacked `cargo/registry/src` persists inside the leased target directory while separate mounts hide peer repository targets and the host runtime directory.
- **Ed25519 build receipts (`src/receipt.rs`).** Only the root coordinator holds the `0600` Ed25519 signing key (`ring`). Every finished job writes an immutable receipt via `persist_noclobber` that pins `(repo, scope, git_ref, sha, tree, prior_sha, run_id, attempt, policy_sha256, verdict, rust_sha256, web_sha256)`.
- **Fail-closed deploy classification and artifact carry-forward (`src/runner.rs`, `src/engine.rs`).** When `prior_sha` has a root-signed sealed `passed` receipt under the same `policy_sha256`, `local-ci` omits `LOCAL_CI_FULL_GATE=1` and classifies the diff from the sealed tip as `nothing`, `web`, or `restart`. Any path outside configured `noop_prefixes`, `noop_suffixes`, or `web_prefixes` defaults to `restart`. Unchanged root-owned sealed artifacts carry forward monotonically without rebuilding.
- **Receipt-gated publishing (`src/deploy.rs`).** Verifies a passing receipt for the exact scope and commit before invoking a repository's configured publish command against root-owned sealed outputs. A `review` receipt authorizes `--preview` only and never authorizes `--production`.
- **Lease-safe target garbage collection (`src/gc.rs`).** Keys target directories strictly on `(scope, Cargo.lock)` and protects active targets with exclusive `flock` leases so pruning skips leased directories even when disk usage exceeds `max_bytes`.
- **Offline Git mirrors and bundles (`src/vcs.rs`).** Runs `/usr/bin/git` with cleared environment variables, `core.hooksPath=/dev/null`, and `GIT_ALLOW_PROTOCOL=file` to maintain local bare mirrors, check remote divergence offline, export verified Git bundles, restore clean bare repositories, and enforce fast-forward remote pushes.
- **Session hooks and escalation (`src/hooks.rs`, `src/push.rs`, `src/lifecycle.rs`).** Detects `git push` and `gh pr merge` commands, tracks pending revisions per session, blocks premature stops until local CI passes, and routes failures to a configurable `--handler` or `LOCAL_CI_ESCALATE_CMD` executable with per-run deduplication.

## Configuration

Repositories and policies live in a TOML registry (`~/.config/local-ci/repos.toml` for the CLI, `/etc/local-ci/repos.toml` for the root daemon). Changing any field in a repository's configuration changes its `policy_sha256` and invalidates prior-policy smart-gate reuse.

```toml
source_root = "/srv/code"
owner_user = "ci-owner"
builder_user = "local-ci"

[repos.app]
path = "/srv/code/app"
github = "acme/app"
pnpm = true
incremental = true
max_bytes = 21474836480
steps = [
	["pnpm", "--dir", "web", "install", "--frozen-lockfile", "--offline"],
	["cargo", "test", "--workspace", "--locked"],
]
review_steps = [
	["cargo", "test", "--workspace", "--locked"],
]

[repos.app.artifacts]
binary = "app"
web_archive = "web.tar"
binary_build = ["cargo", "build", "--locked", "--release", "--bin", "app"]
binary_output = "release/app"
version_prefix = "app"
web_build = ["npm", "--prefix", "web", "run", "build"]
web_dist = "web/dist"
deploy_state = "/var/lib/local-ci/deploy/current.json"

[repos.app.artifacts.rules]
noop_prefixes = ["docs/", "scripts/checks/", "verification/"]
noop_suffixes = [".md"]
web_prefixes = ["web/"]
```

The coordinator permits one active job per repository. Independent repositories can run concurrently. Each worker reads its Linux CPU affinity and passes the number of allowed CPUs to Cargo, Rust tests and `LOCAL_CI_JOBS`. Linux handles contention. Target directory locks still protect builds from concurrent pruning.

Older registries may contain a top-level `broker_socket` or repository `threads` and `memory_mib` fields. The reader accepts valid legacy values and discards them. Rewriting a registry removes those keys. Remove the corresponding environment override from older service configurations as well.

### Structured verification and signed evidence

A repository can require its final check step to publish a `ci.verdict.v1` document. Add a verification table to its entry in the root registry after its gate supports the protocol. Existing repositories without this table continue to use step exit status.

```toml
[repos.app.verification]
compiler = "/usr/local/libexec/compiler"
binary = "out/app"
stages = ["version", "check", "lint", "test", "build", "smoke"]
```

Use the canonical path of a root-owned executable under `/usr`. The coordinator hashes the compiler bytes. The binary path is relative to the checkout and must name a regular file produced by the gate. The ordered stage list applies to both review and landed checks.

The final check must atomically rename its completed JSON document to `LOCAL_CI_VERDICT_PATH` after cleaning up. The worker supplies the following values.

| Document field | Source |
| --- | --- |
| `schema` | Literal `ci.verdict.v1` |
| `job_id`, `attempt` | Integer values of `LOCAL_CI_JOB_ID` and `LOCAL_CI_ATTEMPT` |
| `sha`, `tree` | `LOCAL_CI_BUILD_SHA` and `LOCAL_CI_BUILD_TREE` |
| `verification_policy_sha256`, `plan_sha256` | `LOCAL_CI_VERIFICATION_POLICY_SHA256` and `LOCAL_CI_PLAN_SHA256` |
| `compiler_sha256` | `LOCAL_CI_COMPILER_SHA256` for the executable at `LOCAL_CI_COMPILER_PATH` |
| `binary_sha256` | Digest of the produced binary, nullable on failure |
| `verdict`, `duration_ms` | Terminal outcome and total elapsed milliseconds |
| `stages` | Attempted stages in order, each with `name`, `verdict`, `duration_ms`, `cpu_ms`, `peak_rss_bytes` and `cache_hits` |
| `work_units` | Object with `sql_queries`, `migration_steps`, `max_cone_depth`, `max_reachable_tests` and `test_only_count` |
| `cli_replay_token`, `verify_replay_token` | Separate opaque strings or null. Use the field to choose the replay command. |
| `cleanup` | Object with an array of strings in `dangling_paths` |

All keys are required. Times and counters are unsigned integers. Use null for unavailable CPU, memory, cache and work-unit counters. Counters are informational. The worker checks the terminal outcome against the final step's exit code. The accepted pairs are `passed` with 0, `rejected` with 1, `stalled` with 66 and `infra_error` with 2. A pass requires every configured stage to pass, an empty cleanup list and the exact binary digest. Unknown fields, missing files, symlinks, duplicate output, inconsistent identities and mismatched exits fail the check. The document can occupy up to half of the 1 MiB IPC frame, leaving room for the enclosing proof.

After the isolated process exits, the outer worker publishes a private validated copy and returns the matching exit code. It returns 2 if validation or publication fails. The coordinator independently checks the job, attempt, selected command plan, stage sequence and binary bytes, then removes scratch before signing. A version 2 receipt includes the job ID, runner and policy digests, and the validated gate document when available. A failed run can carry diagnostic evidence. Only a signed passing receipt can authorize reuse. `local-ci status` reports the signed gate outcome and both digests.

### Policy changes and upgrades

The verification policy covers the repository's registry entry, the committed contents of `local-ci.toml` and `ci-graph.toml` when present, the sandbox ABI version, and the compiler digest when configured. The worker plan also binds the selected step arguments and stage order. `policy_sha256` remains a compatibility name for `verification_policy_sha256`. The coordinator records `runner_binary_sha256` separately for provenance. A runner-only upgrade preserves compatible evidence. Bump the sandbox ABI when changing verification semantics.

Restarting with a changed verification policy queues one new attempt for the current main tip while preserving its original landing and run ID. Historical commits cannot be retried through policy rotation. Version 1 receipt signatures remain verifiable over their original bytes. The first transition to the new policy digest requires fresh evidence.

### Offline builds and dependency fetching

Registered builds, tests and packaging run with `bwrap --unshare-net` and `CARGO_NET_OFFLINE=true`. Provision the read-only dependency stores before starting a worker. A missing store fails the job. Direct checks still use the caller's environment and network.

For a repository that needs additional downloads, the administrator can add one `network_fetch` argument array to that repository's table in the root-owned registry. For example, an installation with a trusted fetch helper could use the following entry.

```toml
[repos.app]
path = "/srv/code/app"
check = ["cargo", "test", "--locked"]
network_fetch = ["/usr/local/libexec/local-ci-fetch", "--locked"]
```

Only the helper gets the worker's network. It runs before review and landed builds in a separate namespace with a clean environment, a read-only checkout at `LOCAL_CI_SOURCE_DIR=/tmp/ci/src`, and the leased target at `CARGO_TARGET_DIR=/tmp/ci/target`. It starts in a fresh `/tmp`. It cannot populate the shared read-only stores. A nonzero exit stops the job. The build starts with fresh scratch and no access to the helper's network.

The helper must be a regular executable under `/usr`. The daemon and worker check that root owns the file and each parent directory, that only root has write access, and that the path contains no symlinks. Install and audit it separately. Treat the checkout and any previous target contents as untrusted data. Read only the required manifests, verify pinned downloads, and publish them atomically into the target. Never run project hooks, load project configuration as code or use a checkout script as the helper. The helper path and arguments contribute to this repository's policy digest. `local-ci doctor` reports whether the policy includes a fetch phase. There is no global network switch.

Keep `/var/lib/local-ci/jobs` on the intended disk-backed volume. The worker checks ownership and permissions, rejects symlinks, and refuses scratch on another mount or on tmpfs or ramfs. Each phase gets a new private directory under `jobs/<id>/tmp`, mounted at `/tmp` with mode `0700`. The coordinator removes scratch on completion, failure or cancellation and reconciles interrupted jobs on restart. The host administrator is responsible for mounting and verifying the intended encrypted volume before starting the service. Workers require Linux support for `openat2` and `close_range` with `CLOSE_RANGE_CLOEXEC`.

### Service settings

Before starting the coordinator, run the installed binary as root in the daemon's filesystem namespace.

```sh
/usr/local/lib/local-ci/local-ci preflight --json
```

The command checks the installed executable, registry, accounts, source branches, signing key pair, configured compilers and fetch helpers, ledger history, job volume and dependency stores. It reads the same paths as the daemon. It never reconciles interrupted jobs or writes to the ledger. Success reports `ok`, repository and job counts, and `runner_binary_sha256`. An error returns exit code 2. The worker still checks its own permissions and isolation at launch.

Use `preflight --receipts --json` to audit a staged history. The command verifies signatures, job identities and verdicts for terminal receipts. A missing passing receipt or malformed receipt stops the audit. The report lists `verified_receipts`, `verified_passes`, `verified_failures`, `unsigned_failures`, `skipped_active` and `skipped_superseded`. Interrupted failures can lack signed evidence. This audit checks historical signatures. Deployment additionally checks the current policy and sealed files.

For a systemd worker with a read-only filesystem, bind the entire `/var/lib/local-ci/jobs/%i` directory writable along with `/var/lib/local-ci/cache/targets`. The root-owned job directory and request remain protected by their file modes. Separate bind mounts for `tmp` or `out` cross the mount boundary that the worker checks when opening scratch and verdict files.

The following environment variables configure paths and hooks.

- `LOCAL_CI_SOURCE_ROOT` sets the allowed parent directory for registered checkouts.
- `LOCAL_CI_OWNER_USER` and `LOCAL_CI_BUILDER_USER` select the socket client and unprivileged worker accounts.
- `LOCAL_CI_ESCALATE_CMD` sets the default executable invoked by `local-ci escalate`.
- `LOCAL_CI_POST_GREEN_HOOK` runs an optional hook when `local-ci watch` observes a passing landed build on `refs/heads/main`.
- `LOCAL_CI_POST_MERGE_GC_UNIT` and `LOCAL_CI_SKIP_POST_MERGE_GC` configure or disable the non-blocking post-merge systemd user GC trigger.

## Formal verification

`verification/local-ci/LocalCi.tla` models coordinator lifecycle, sandbox cache isolation and verification evidence. With deadlock checking enabled, `everystate` 0.4.1 checks all 16 invariants over 7,957 generated states and 3,571 distinct states. Each of 82 mutations must fail on its designated invariant.

| Property | Invariant enforced | Broken variants caught |
|---|---|---|
| `V-01` | At most one job per repository is `running` at a time. | `V-01a` |
| `V-02` | Landed `main` revisions form a contiguous `prior_sha` to `sha` chain with no gaps. | `V-02a` |
| `V-03` | Coordinator crash and restart reconciles interrupted `running` jobs and reclaims target leases. | `V-03a` |
| `V-04` | Only root signs immutable receipts, and only exact root-signed sealed `landed` evidence authorizes promotion. | `V-04a`, `V-04b` |
| `V-05` | Target GC never deletes a target directory while a job holds its exclusive `flock` lease. | `V-05a` |
| `V-06` | Canonical sandbox paths (`/tmp/ci/{src,out,target}`) and build env never leak `job_id` or host target keys. | `V-06a`, `V-06b`, `V-06c` |
| `V-07` | Immutable dependency stores reject symlinks and credentials, mount `--ro-bind` with zero bulk copy, and stay untouched. | `V-07a`, `V-07b`, `V-07c` |
| `V-08` | Unpacked `cargo/registry/src` persists in the leased target while `--tmpfs` hides peer repository targets. | `V-08a`, `V-08b` |
| `V-09` | Target directory keys depend only on `(scope, Cargo.lock)`, never on `policy_sha256` or commit SHA. | `V-09a` |
| `V-10` | Workers preserve validated outcomes. Smart diff-routed landed checks require a same-policy root-signed sealed pass for `prior_sha`. | `V-10a` through `V-10h` |
| `V-11` | Carrying forward sealed deploy artifacts requires a valid prior same-policy sealed pass and monotonic deploy classification. | `V-11a` |
| `V-12` | Only a current tip can rotate to a new policy, with one new attempt and no duplicate landing or reuse of stale evidence. | `V-12a` through `V-12e` |
| `V-13` | Only a sealed, current preparation can become a signed landing. Replayed requests and publications preserve job identity. | `V-13a` through `V-13q` |
| `V-14` | Worker requests mark both kinds of preparation and leave ordinary landed and review jobs unmarked. | `V-14a` through `V-14d` |
| `V-15` | An obsolete or cancelled worker keeps its lease and scratch through exit. Stop attempts target only a verified preparation. | `V-15a` through `V-15v` |
| `V-16` | Recovery requires a verified stop or an idle unit before cleanup. | `V-16a` through `V-16j` |

## Quickstart

Build and run the full test suite on Linux with `bubblewrap`, unprivileged user namespaces and a disk-backed Cargo target directory.

```sh
cargo fmt --check
cargo test --locked
```

Run the model checker and all 82 mutations with `everystate` 0.4.1 and `jq`.

```sh
verification/local-ci/verify.sh --check-broken
```

Use the audit option to include the Rust tests for receipts, policy rotation, structured verification, and sandbox behavior.

```sh
verification/local-ci/verify.sh --check-broken --audit-verifiers
```

Inspect CLI subcommands:

```sh
cargo run -- --help
```

## Repository layout

- `src/direct.rs` runs unsigned checks for `local-check` and `local-ci direct`.
- `src/engine.rs` implements the coordinator ledger, landing journal, scheduling, reconciliation, and receipt lookup.
- `src/runner.rs` plans dependencies and canonical environments, preserves source mtimes and seals artifacts.
- `src/runner/isolation.rs` creates private scratch and constructs separate fetch and build sandboxes.
- `src/receipt.rs` implements Ed25519 receipt signing and verification.
- `src/verdict.rs` checks structured verification plans, outcomes and binary digests.
- `src/gc.rs` implements `flock`-leased target caching and disk budget pruning.
- `src/ipc.rs` implements the Unix socket protocol and `SO_PEERCRED` authentication.
- `src/vcs.rs` implements sanitized offline bare mirrors, bundle export and restore, divergence checks, and fast-forward pushes.
- `src/deploy.rs` implements receipt-gated sealed directory publishing.
- `src/observe.rs` implements strict run observation and batch manifest verification.
- `src/hooks.rs`, `src/push.rs`, and `src/lifecycle.rs` implement session hooks, shell push parsing, failure escalation, and post-green lifecycle triggers.
- `src/config.rs` defines the TOML registry schema, path validation, and atomic file helpers.
- `verification/local-ci/` holds `LocalCi.tla`, `LocalCi.cfg`, and `verify.sh`.

## License

MIT. See [LICENSE](LICENSE).
