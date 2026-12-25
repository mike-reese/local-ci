use super::*;
use crate::config::{now_ms, run_declarative_hook, PublishConfig, RuntimeLayout};
use crate::land::{advance_release, mark_landed, trip_breaker, ReleaseAdvance};
use crate::merge_tree::merge_three_way;
use crate::store::{
    make_id, NewSubmission, Plane1State, Plane2State, ReceiptIndexInput, StageSpanInput,
    SubmissionRow, WavePublishIntent, MACHINE_PLANE1, MACHINE_PLANE2,
};
use crate::wt::{current_boot_id, ephemeral_owner_file, worktree_parent_for, EphemeralOwner};
use std::collections::BTreeSet;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::Instant;

pub const RELEASE_BREAKER_THRESHOLD: usize = 2;
pub const LAND_SLICE: &str = "local-ci-land.slice";
pub const RELEASE_SLICE: &str = "local-ci-release.slice";
pub const DEFAULT_MAX_REPAIR_ATTEMPTS: usize = 4;

static ID_SEQ: AtomicU64 = AtomicU64::new(1);
static PLANE1_SCOPE_SEQ: AtomicU64 = AtomicU64::new(1);
static LAND_SYSTEMD_RUN_AVAILABLE: OnceLock<bool> = OnceLock::new();
static SYSTEMD_RUN_AVAILABLE: OnceLock<bool> = OnceLock::new();

fn next_unique_id(prefix: &str, scope: &str, seed: &str) -> String {
    let seq = ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let ts = now_ms();
    make_id(prefix, format!("{scope}:{seed}:{ts}:{seq}").as_bytes())
}

fn sanitize_unit_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "0".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Generates a unique transient scope unit name for a Plane 1 wave step:
/// `local-ci-wave-<sanitized_job_id>-<step_idx>-<seq>.scope`.
pub fn plane1_scope_unit_name(job_id: &str, step_idx: usize) -> String {
    let sanitized = sanitize_unit_component(job_id);
    let n = PLANE1_SCOPE_SEQ.fetch_add(1, Ordering::Relaxed);
    let seq = (u64::from(std::process::id()) * 1_000_000).saturating_add(n);
    format!("local-ci-wave-{sanitized}-{step_idx}-{seq}.scope")
}

/// Wraps a Plane 1 wave command inside
/// `systemd-run --user --scope --collect --quiet --slice=local-ci-land.slice --unit=<unit> --expand-environment=no -- ...`
/// when `use_systemd_run` is enabled (zero static compute caps or property overrides).
/// `--collect` sets `CollectMode=inactive-or-failed` so OOM-killed or failed transient scopes
/// unload cleanly once `local-ci` has captured their outcome instead of sticking in `systemctl --failed`.
pub fn plane1_slice_argv(argv: &[String], unit_name: &str, use_systemd_run: bool) -> Vec<String> {
    if !use_systemd_run || argv.is_empty() {
        return argv.to_vec();
    }
    let slice_arg = format!("--slice={LAND_SLICE}");
    let unit_arg = format!("--unit={unit_name}");
    let mut wrapped = Vec::with_capacity(argv.len() + 9);
    wrapped.push("/usr/bin/systemd-run".to_owned());
    wrapped.push("--user".to_owned());
    wrapped.push("--scope".to_owned());
    wrapped.push("--collect".to_owned());
    wrapped.push("--quiet".to_owned());
    wrapped.push(slice_arg);
    wrapped.push(unit_arg);
    wrapped.push("--expand-environment=no".to_owned());
    wrapped.push("--".to_owned());
    wrapped.extend(argv.iter().cloned());
    wrapped
}

pub(crate) fn apply_minimal_systemd_manager_env(cmd: &mut Command) {
    cmd.env_clear().env("PATH", "/usr/bin:/bin");
    for key in [
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
        "USER",
        "HOME",
    ] {
        if let Some(val) = std::env::var_os(key).filter(|v| !v.is_empty()) {
            cmd.env(key, val);
        }
    }
}

pub(crate) fn plane1_systemd_run_available() -> bool {
    if std::env::var("LOCAL_CI_NO_SYSTEMD_RUN").as_deref() == Ok("1") {
        return false;
    }
    *LAND_SYSTEMD_RUN_AVAILABLE.get_or_init(|| {
        if !Path::new("/usr/bin/systemd-run").is_file() {
            return false;
        }
        let mut cmd = Command::new("/usr/bin/systemd-run");
        apply_minimal_systemd_manager_env(&mut cmd);
        cmd.args([
            "--user",
            "--scope",
            "--collect",
            "--quiet",
            &format!("--slice={LAND_SLICE}"),
            "--expand-environment=no",
            "--",
            "/usr/bin/true",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    })
}

/// Wraps a Plane 2 release command inside `systemd-run --user --scope --collect --quiet --slice=local-ci-release.slice -- ...`
/// when `use_systemd_run` is enabled.
/// `--collect` sets `CollectMode=inactive-or-failed` so OOM-killed or failed transient scopes
/// unload cleanly after `local-ci` records the release outcome.
pub fn plane2_slice_argv(argv: &[String], use_systemd_run: bool) -> Vec<String> {
    if !use_systemd_run || argv.is_empty() {
        return argv.to_vec();
    }
    let slice_arg = format!("--slice={RELEASE_SLICE}");
    let mut wrapped = Vec::with_capacity(argv.len() + 7);
    wrapped.push("/usr/bin/systemd-run".to_owned());
    wrapped.push("--user".to_owned());
    wrapped.push("--scope".to_owned());
    wrapped.push("--collect".to_owned());
    wrapped.push("--quiet".to_owned());
    wrapped.push(slice_arg);
    wrapped.push("--".to_owned());
    wrapped.extend(argv.iter().cloned());
    wrapped
}

fn systemd_run_user_available() -> bool {
    if std::env::var("LOCAL_CI_NO_SYSTEMD_RUN").as_deref() == Ok("1") {
        return false;
    }
    *SYSTEMD_RUN_AVAILABLE.get_or_init(|| {
        if !Path::new("/usr/bin/systemd-run").is_file() {
            return false;
        }
        Command::new("/usr/bin/systemd-run")
            .args([
                "--user",
                "--scope",
                "--collect",
                "--quiet",
                &format!("--slice={RELEASE_SLICE}"),
                "--",
                "/usr/bin/true",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    })
}

pub fn run_plane2_in_release_slice(
    hook_name: &str,
    argv: &[String],
    cwd: &Path,
    env: &[(&str, String)],
) -> Result<()> {
    if argv.is_empty() {
        return Ok(());
    }
    let use_systemd = systemd_run_user_available();
    let wrapped = plane2_slice_argv(argv, use_systemd);
    run_declarative_hook(hook_name, &wrapped, cwd, env)
}

/// Mathematically terminating monotone progress tracker for Ephemeral Bugfix Repair.
/// Guarantees termination in at most `min(|FailSet_0|, max_attempts)` iterations by enforcing:
///   1. `FailSet_k ∉ Seen` (no oscillation/cycles)
///   2. `FailSet_k ⊂ FailSet_{k-1}` (strict proper subset: cardinality strictly decreases)
#[derive(Debug, Clone)]
pub struct MonotoneRepairTracker {
    seen: BTreeSet<BTreeSet<String>>,
    last_fail_set: Option<BTreeSet<String>>,
    attempts: usize,
    max_attempts: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepairProgress {
    Passed,
    Improved { remaining: usize },
    StalledCycle,
    StalledNonMonotone,
    Exhausted,
}

impl MonotoneRepairTracker {
    pub fn new(max_attempts: usize) -> Self {
        Self {
            seen: BTreeSet::new(),
            last_fail_set: None,
            attempts: 0,
            max_attempts,
        }
    }

    pub fn attempts(&self) -> usize {
        self.attempts
    }

    pub fn seen_count(&self) -> usize {
        self.seen.len()
    }

    pub fn record_fail_set(&mut self, fail_set: BTreeSet<String>) -> RepairProgress {
        if fail_set.is_empty() {
            return RepairProgress::Passed;
        }
        if self.seen.contains(&fail_set) {
            return RepairProgress::StalledCycle;
        }
        if let Some(prev) = &self.last_fail_set {
            let is_strict_subset = fail_set.is_subset(prev) && fail_set.len() < prev.len();
            if !is_strict_subset {
                return RepairProgress::StalledNonMonotone;
            }
            if self.attempts >= self.max_attempts {
                return RepairProgress::Exhausted;
            }
            self.attempts += 1;
        }
        let remaining = fail_set.len();
        self.seen.insert(fail_set.clone());
        self.last_fail_set = Some(fail_set);
        RepairProgress::Improved { remaining }
    }
}

pub(crate) fn extract_failure_signatures(err_text: &str) -> BTreeSet<String> {
    let mut sigs = BTreeSet::new();
    if let Some(start) = err_text.find("[signatures=") {
        let rest = &err_text[start + "[signatures=".len()..];
        if let Some(end) = rest.find(']') {
            for item in rest[..end].split(',') {
                let trimmed = item.trim();
                if !trimmed.is_empty() {
                    sigs.insert(trimmed.to_owned());
                }
            }
        }
    }
    for line in err_text.lines() {
        let trimmed = line.trim();
        let sig_line = trimmed
            .strip_prefix("stderr=")
            .or_else(|| trimmed.strip_prefix("stdout="))
            .unwrap_or(trimmed)
            .trim();
        if let Some(sig) = sig_line.strip_prefix("SIG:") {
            let sig = sig.trim();
            if !sig.is_empty() {
                sigs.insert(sig.to_owned());
            }
        } else if let Some(rest) = sig_line.strip_prefix("FAIL ") {
            let token = rest.split_whitespace().next().unwrap_or(rest).trim();
            if !token.is_empty() {
                sigs.insert(format!("fail:{token}"));
            }
        } else if trimmed.starts_with("test ") && trimmed.ends_with("... FAILED") {
            let name = trimmed
                .trim_start_matches("test ")
                .trim_end_matches("... FAILED")
                .trim();
            if !name.is_empty() {
                sigs.insert(format!("test:{name}"));
            }
        } else if trimmed.starts_with("error[E") {
            if let Some(end) = trimmed.find(']') {
                sigs.insert(trimmed[..=end].to_owned());
            }
        }
    }
    if sigs.is_empty() {
        let h = digest(err_text.trim().as_bytes());
        sigs.insert(format!("err:{}", &h[..12]));
    }
    sigs
}

struct TempPinGuard {
    repo_path: PathBuf,
    ref_name: String,
}

impl TempPinGuard {
    fn create(repo_path: &Path, ref_name: String, sha: &str) -> Result<Self> {
        vcs::git(repo_path, &["update-ref", &ref_name, sha])?;
        Ok(Self {
            repo_path: repo_path.to_path_buf(),
            ref_name,
        })
    }
}

impl Drop for TempPinGuard {
    fn drop(&mut self) {
        let _ = vcs::git(&self.repo_path, &["update-ref", "-d", &self.ref_name]);
    }
}

/// RAII ephemeral worktree checkout under `<repo>-wt/.ephemeral/<kind>-<id>`.
/// Tears down unconditionally on exit, and stamps `(pid, boot_id)` so `wt gc`
/// and daemon startup can sweep stale directories after a hard crash.
struct EphemeralCheckoutGuard {
    repo_path: PathBuf,
    checkout_path: PathBuf,
    owner_path: PathBuf,
}

impl EphemeralCheckoutGuard {
    fn create(
        repo_name: &str,
        repo_path: &Path,
        kind: &str,
        id_seed: &str,
        base_sha: &str,
    ) -> Result<Self> {
        let wt_parent = worktree_parent_for(repo_path)?;
        let eph_root = wt_parent.join(".ephemeral");
        fs::create_dir_all(&eph_root)?;
        let slug = format!("{kind}-{}", next_unique_id("eph", repo_name, id_seed));
        let checkout_path = eph_root.join(&slug);
        let owner_path = ephemeral_owner_file(&eph_root, &slug);
        let owner = EphemeralOwner {
            pid: std::process::id(),
            boot_id: current_boot_id(),
            kind: kind.to_owned(),
            repo: repo_name.to_owned(),
            created_ms: now_ms(),
        };
        atomic(&owner_path, &serde_json::to_vec(&owner)?, 0o600)?;
        let checkout_str = checkout_path.to_string_lossy().into_owned();
        if let Err(err) = vcs::git(
            repo_path,
            &["worktree", "add", "--detach", &checkout_str, base_sha],
        ) {
            let _ = fs::remove_dir_all(&checkout_path);
            let _ = fs::remove_file(&owner_path);
            return Err(err).context("creating ephemeral checkout");
        }
        Ok(Self {
            repo_path: repo_path.to_path_buf(),
            checkout_path,
            owner_path,
        })
    }

    fn path(&self) -> &Path {
        &self.checkout_path
    }
}

impl Drop for EphemeralCheckoutGuard {
    fn drop(&mut self) {
        let path_str = self.checkout_path.to_string_lossy().into_owned();
        let _ = vcs::git(
            &self.repo_path,
            &["worktree", "remove", "--force", &path_str],
        );
        let _ = fs::remove_dir_all(&self.checkout_path);
        let _ = fs::remove_file(&self.owner_path);
        let _ = vcs::git(&self.repo_path, &["worktree", "prune"]);
    }
}

fn commit_tree(
    repo_path: &Path,
    tree_oid: &str,
    parents: &[&str],
    message: &str,
) -> Result<String> {
    let mut cmd = vcs::git_command(repo_path);
    cmd.env("GIT_AUTHOR_NAME", "local-ci")
        .env("GIT_AUTHOR_EMAIL", "local-ci@localhost")
        .env("GIT_COMMITTER_NAME", "local-ci")
        .env("GIT_COMMITTER_EMAIL", "local-ci@localhost")
        .arg("commit-tree")
        .arg(tree_oid);
    for parent in parents {
        cmd.arg("-p").arg(parent);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawning git commit-tree")?;
    child.stdin.take().unwrap().write_all(message.as_bytes())?;
    let out = child.wait_with_output()?;
    ensure!(
        out.status.success(),
        "git commit-tree failed: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    let sha = String::from_utf8(out.stdout)?.trim().to_owned();
    ensure!(lower_hex(&sha, 40), "invalid commit-tree SHA {sha}");
    Ok(sha)
}

fn default_integrator_session() -> String {
    std::env::var("LOCAL_CI_INTEGRATOR_SESSION")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "local-ci:conveyor".to_owned())
}

fn default_integrator_model() -> String {
    std::env::var("LOCAL_CI_INTEGRATOR_MODEL")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "deterministic-merge-tree".to_owned())
}

fn build_wave_commit_message(
    wave_id: &str,
    batch: &[SubmissionRow],
    integrator_session: &str,
    integrator_model: &str,
) -> String {
    let mut msg = format!(
        "local-ci: land wave {wave_id} ({} submission(s))\n",
        batch.len()
    );
    msg.push('\n');
    for sub in batch {
        if let Some(task) = &sub.task_id {
            msg.push_str(&format!("Task: {task}\n"));
        }
    }
    msg.push_str("Actor-Kind: service\n");
    msg.push_str("Agent-Role: integrator\n");
    msg.push_str("Integrator-Agent: local-ci\n");
    msg.push_str(&format!("Integrator-Session: {integrator_session}\n"));
    msg.push_str(&format!("Integrator-Model: {integrator_model}\n"));
    msg.push_str(&format!("Wave: {wave_id}\n"));
    msg
}

fn diff_paths_between(repo_path: &Path, from_sha: &str, to_sha: &str) -> Vec<String> {
    if from_sha == to_sha {
        return Vec::new();
    }
    let Ok(bytes) = vcs::git_bytes(
        repo_path,
        &[
            "diff",
            "--no-renames",
            "--name-only",
            "-z",
            from_sha,
            to_sha,
        ],
    ) else {
        return Vec::new();
    };
    bytes
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .filter_map(|entry| std::str::from_utf8(entry).ok().map(str::to_owned))
        .collect()
}

fn has_origin_remote(repo_path: &Path) -> bool {
    Command::new("/usr/bin/git")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["-C"])
        .arg(repo_path)
        .args(["remote", "get-url", "origin"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn read_origin_main(repo_path: &Path) -> Result<Option<String>> {
    if !has_origin_remote(repo_path) {
        return Ok(None);
    }
    let out = Command::new("/usr/bin/git")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["-c", "core.hooksPath=/dev/null", "-C"])
        .arg(repo_path)
        .args(["ls-remote", "--refs", "origin", MAIN])
        .stdin(Stdio::null())
        .output()
        .context("running git ls-remote origin refs/heads/main")?;
    ensure!(
        out.status.success(),
        "git ls-remote origin failed: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    let stdout = String::from_utf8(out.stdout)?;
    let sha = stdout
        .lines()
        .next()
        .and_then(|line| line.split_once('\t'))
        .map(|(sha, _)| sha.trim().to_owned());
    Ok(sha)
}

/// Advances `refs/heads/main` with compare-and-swap:
/// - When remote `origin` exists: pushes via `git -c core.hooksPath=/dev/null push --no-verify
///   --atomic --force-with-lease=refs/heads/main:<base> origin <candidate>:refs/heads/main`
///   with `LOCAL_CI_LAND_PUSH=1`, then CAS fast-forwards local `refs/heads/main`.
/// - When no `origin` remote exists: runs local CAS `git update-ref refs/heads/main <candidate> <base>`.
fn cas_publish_main(repo_path: &Path, base_sha: &str, candidate_sha: &str) -> Result<bool> {
    if has_origin_remote(repo_path) {
        let lease_arg = format!("--force-with-lease={MAIN}:{base_sha}");
        let refspec = format!("{candidate_sha}:{MAIN}");
        let out = Command::new("/usr/bin/git")
            .env("LOCAL_CI_LAND_PUSH", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(["-c", "core.hooksPath=/dev/null", "-C"])
            .arg(repo_path)
            .args([
                "push",
                "--no-verify",
                "--atomic",
                &lease_arg,
                "origin",
                &refspec,
            ])
            .stdin(Stdio::null())
            .output()
            .context("spawning git push --force-with-lease")?;
        ensure!(
            out.status.success(),
            "remote CAS push --force-with-lease failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
        vcs::git(repo_path, &["update-ref", MAIN, candidate_sha, base_sha])
            .context("fast-forwarding local refs/heads/main after remote CAS push")?;
        let _ = vcs::git(
            repo_path,
            &["update-ref", "refs/remotes/origin/main", candidate_sha],
        );
        Ok(true)
    } else {
        vcs::git(repo_path, &["update-ref", MAIN, candidate_sha, base_sha])
            .context("compare-and-swap on local refs/heads/main")?;
        Ok(false)
    }
}

fn format_conflict_reason(paths: &[String], reason: Option<&str>, route: &str) -> String {
    format!(
        "conflict: {}",
        json!({
            "paths": paths,
            "reason": reason,
            "route": route,
        })
    )
}

fn is_repair_eligible(sub: &SubmissionRow) -> bool {
    let Ok(val) = serde_json::from_str::<Value>(&sub.intent_json) else {
        return true;
    };
    val.get("repair_eligible")
        .and_then(Value::as_bool)
        .unwrap_or(true)
}

struct FoldBatchResult {
    clean: Vec<SubmissionRow>,
    merged_tree: Option<String>,
    conflicts: Vec<(SubmissionRow, String)>,
    integrator_session: String,
    integrator_model: String,
}

struct VerifiedWave {
    job: Job,
    report: Option<verdict::Envelope>,
    cgroup_peak_bytes: Option<u64>,
    full_gate: bool,
    policy_sha256: String,
    repaired: bool,
    candidate_sha: String,
    tree_oid: String,
}

#[derive(Default)]
struct Plane1Summary {
    waves_landed: Vec<Value>,
    conflicts: Vec<Value>,
    failed: Vec<Value>,
    splits: usize,
    repairs: usize,
}

impl Engine {
    /// Startup / explicit crash-reconciliation for in-flight `publishing` waves recorded
    /// in SQLite WAL (`wave_publish_intents`). Compares `origin/main` (or local `main`)
    /// against `(base_sha, candidate_sha)` and converges idempotently.
    pub fn reconcile_publishing_waves(&self) -> Result<Value> {
        let _conveyor = self.conveyor_lock.lock().unwrap();
        let intents = self.store.open_readonly()?.list_publishing_intents(None)?;
        let mut reconciled = Vec::new();

        for intent in intents {
            let Ok(repo_cfg) = self.registry.repo(&intent.repo) else {
                let _ = self.store.clear_publishing_intent(&intent.wave_id);
                continue;
            };
            let remote_main = read_origin_main(&repo_cfg.path).ok().flatten();
            let local_main = vcs::read_git_ref_main(&repo_cfg.path)
                .or_else(|_| vcs::rev(&repo_cfg.path, MAIN))?;
            let subs = self
                .store
                .open_readonly()?
                .list_wave_submissions(&intent.wave_id)?;

            let candidate_won = match remote_main.as_deref() {
                Some(r) => r == intent.candidate_sha,
                None => local_main == intent.candidate_sha,
            };
            let base_unchanged = match remote_main.as_deref() {
                Some(r) => r == intent.base_sha,
                None => local_main == intent.base_sha,
            };

            if candidate_won {
                if local_main == intent.base_sha {
                    let _ = vcs::git(
                        &repo_cfg.path,
                        &["update-ref", MAIN, &intent.candidate_sha, &intent.base_sha],
                    );
                }
                let primary_sub_id = subs
                    .first()
                    .map(|s| s.submission_id.clone())
                    .unwrap_or_else(|| format!("sha:{}", intent.candidate_sha));
                let job_id =
                    self.ensure_reconciled_wave_receipt(&intent, repo_cfg, &primary_sub_id)?;
                let mut landed_ids = Vec::new();
                for sub in &subs {
                    if sub.state == Plane1State::Publishing {
                        mark_landed(
                            &self.store,
                            Some(&self.events),
                            &intent.repo,
                            repo_cfg,
                            &sub.submission_id,
                            &intent.candidate_sha,
                        )?;
                    }
                    landed_ids.push(sub.submission_id.clone());
                }
                self.store
                    .update_wave(&intent.wave_id, "landed", Some(&intent.candidate_sha))?;
                self.store.clear_publishing_intent(&intent.wave_id)?;
                let seq = self.store.emit_event(
                    &intent.repo,
                    "wave.landed",
                    &json!({
                        "wave_id": intent.wave_id,
                        "repo": intent.repo,
                        "base_sha": intent.base_sha,
                        "head_sha": intent.candidate_sha,
                        "job_id": job_id,
                        "submission_ids": landed_ids,
                        "reconciled": true,
                    }),
                    false,
                )?;
                self.events.publish(seq);
                reconciled.push(json!({
                    "wave_id": intent.wave_id,
                    "repo": intent.repo,
                    "outcome": "converged_landed",
                    "head_sha": intent.candidate_sha,
                }));
            } else if base_unchanged {
                // Push/CAS never reached origin/main before crash. If we have a valid
                // prepared passing job and commit in ODB, complete the CAS idempotently;
                // otherwise abort cleanly.
                let can_retry = vcs::rev(&repo_cfg.path, &intent.candidate_sha).is_ok()
                    && intent.job_id.is_some_and(|jid| {
                        self.ledger
                            .lock()
                            .unwrap()
                            .jobs
                            .get((jid - 1) as usize)
                            .is_some_and(|j| {
                                j.state == State::Passed
                                    && j.identity.revision.sha == intent.candidate_sha
                            })
                    });
                if can_retry
                    && cas_publish_main(&repo_cfg.path, &intent.base_sha, &intent.candidate_sha)
                        .is_ok()
                {
                    let primary_sub_id = subs
                        .first()
                        .map(|s| s.submission_id.clone())
                        .unwrap_or_else(|| format!("sha:{}", intent.candidate_sha));
                    let job_id =
                        self.ensure_reconciled_wave_receipt(&intent, repo_cfg, &primary_sub_id)?;
                    let mut landed_ids = Vec::new();
                    for sub in &subs {
                        if sub.state == Plane1State::Publishing {
                            mark_landed(
                                &self.store,
                                Some(&self.events),
                                &intent.repo,
                                repo_cfg,
                                &sub.submission_id,
                                &intent.candidate_sha,
                            )?;
                        }
                        landed_ids.push(sub.submission_id.clone());
                    }
                    self.store.update_wave(
                        &intent.wave_id,
                        "landed",
                        Some(&intent.candidate_sha),
                    )?;
                    self.store.clear_publishing_intent(&intent.wave_id)?;
                    let seq = self.store.emit_event(
                        &intent.repo,
                        "wave.landed",
                        &json!({
                            "wave_id": intent.wave_id,
                            "repo": intent.repo,
                            "base_sha": intent.base_sha,
                            "head_sha": intent.candidate_sha,
                            "job_id": job_id,
                            "submission_ids": landed_ids,
                            "reconciled": true,
                        }),
                        false,
                    )?;
                    self.events.publish(seq);
                    reconciled.push(json!({
                        "wave_id": intent.wave_id,
                        "repo": intent.repo,
                        "outcome": "converged_retried_landed",
                        "head_sha": intent.candidate_sha,
                    }));
                } else {
                    for sub in &subs {
                        if sub.state == Plane1State::Publishing {
                            let (_, seq) = self.store.transition_submission(
                                &sub.submission_id,
                                Plane1State::Quarantined,
                                "publishing interrupted before ref advance",
                                None,
                                None,
                            )?;
                            self.events.publish(seq);
                        }
                    }
                    self.store.update_wave(&intent.wave_id, "failed", None)?;
                    self.store.clear_publishing_intent(&intent.wave_id)?;
                    reconciled.push(json!({
                        "wave_id": intent.wave_id,
                        "repo": intent.repo,
                        "outcome": "aborted_unpushed",
                    }));
                }
            } else {
                for sub in &subs {
                    if sub.state == Plane1State::Publishing {
                        let (_, seq) = self.store.transition_submission(
                            &sub.submission_id,
                            Plane1State::Quarantined,
                            "publishing superseded by concurrent main advance",
                            None,
                            None,
                        )?;
                        self.events.publish(seq);
                    }
                }
                self.store.update_wave(&intent.wave_id, "failed", None)?;
                self.store.clear_publishing_intent(&intent.wave_id)?;
                reconciled.push(json!({
                    "wave_id": intent.wave_id,
                    "repo": intent.repo,
                    "outcome": "aborted_diverged",
                }));
            }
        }

        Ok(json!({
            "ok": true,
            "reconciled": reconciled,
        }))
    }

    fn ensure_reconciled_wave_receipt(
        &self,
        intent: &WavePublishIntent,
        repo_cfg: &Repo,
        diff_id: &str,
    ) -> Result<u64> {
        let existing = {
            let ledger = self.ledger.lock().unwrap();
            ledger
                .landings
                .iter()
                .rev()
                .find(|l| l.repo == intent.repo && l.after == intent.candidate_sha)
                .map(|l| l.job_id)
        };
        if let Some(job_id) = existing {
            return Ok(job_id);
        }
        if let Some(jid) = intent.job_id {
            let prep_job = self
                .ledger
                .lock()
                .unwrap()
                .jobs
                .get((jid - 1) as usize)
                .cloned();
            if let Some(job) = prep_job {
                if job.state == State::Passed && job.candidate().is_some() {
                    let report = self.read_receipt(&job).ok().and_then(|r| r.payload.gate);
                    let full_gate = !job.prior(self).passed;
                    return self.promote_prepared_wave(
                        &intent.repo,
                        repo_cfg,
                        &job,
                        diff_id,
                        report,
                        full_gate,
                    );
                }
            }
        }
        self.record_wave_receipt_fallback(
            &intent.repo,
            repo_cfg,
            &intent.base_sha,
            &intent.candidate_sha,
            &intent.tree_sha,
            &intent.policy_sha256,
            diff_id,
            None,
            true,
        )
    }

    /// Plane 1 conveyor processor: groups queued submissions per repo into waves,
    /// assembles candidate commits via Tier 0a/0b `merge_tree` (plus optional Tier 1
    /// Neutral Integrator), verifies candidate trees inside `bwrap --unshare-net`
    /// (with deterministic binary split and optional monotone Ephemeral Bugfix Repair),
    /// persists `publishing` WAL intent, advances `refs/heads/main` via remote
    /// `--force-with-lease` or local CAS, promotes the prepared receipt, calls
    /// `land::mark_landed`, and emits `wave.landed` onto `events_outbox`.
    pub fn process_pending_submissions(&self) -> Result<Value> {
        let _conveyor = self.conveyor_lock.lock().unwrap();
        let mut summary = Plane1Summary::default();

        for (repo_name, repo_cfg) in &self.registry.repos {
            let ro = self.store.open_readonly()?;
            if ro
                .repo_controls(Some(repo_name))?
                .first()
                .is_some_and(|c| c.paused)
            {
                continue;
            }
            let queued = ro.list_queued_submissions(repo_name)?;
            if queued.is_empty() {
                continue;
            }
            drop(ro);

            let base_main = vcs::read_git_ref_main(&repo_cfg.path)
                .or_else(|_| vcs::rev(&repo_cfg.path, MAIN))?;
            let sub_ids: Vec<String> = queued.iter().map(|s| s.submission_id.clone()).collect();
            let wave_id = next_unique_id("wave", repo_name, &base_main);
            self.store
                .create_wave(&wave_id, repo_name, &base_main, "partitioned", &sub_ids)?;

            for sub in &queued {
                let (_, seq) = self.store.transition_submission(
                    &sub.submission_id,
                    Plane1State::Integrating,
                    &format!("assigned to wave {wave_id}"),
                    None,
                    None,
                )?;
                self.events.publish(seq);
            }
            self.store.update_wave(&wave_id, "merging", None)?;

            let merge_started_ms = now_ms();
            let merge_timer = Instant::now();
            let FoldBatchResult {
                clean,
                merged_tree,
                conflicts: merge_conflicts,
                integrator_session,
                integrator_model,
            } = self.fold_batch_onto_base(repo_name, repo_cfg, &base_main, &queued)?;
            let merge_ended_ms = now_ms();
            let merge_wall_ms = merge_timer.elapsed().as_millis() as u64;

            for (sub, reason) in merge_conflicts {
                let (_, seq) = self.store.transition_submission(
                    &sub.submission_id,
                    Plane1State::Quarantined,
                    &reason,
                    None,
                    None,
                )?;
                self.events.publish(seq);
                let _ = self.store.insert_stage_span(&StageSpanInput {
                    span_id: next_unique_id("span", &wave_id, &sub.submission_id),
                    job_id: None,
                    repo: repo_name.clone(),
                    diff_id: Some(sub.submission_id.clone()),
                    wave_id: Some(wave_id.clone()),
                    release_id: None,
                    plane: MACHINE_PLANE1.to_owned(),
                    stage: Plane1State::Integrating.as_str().to_owned(),
                    unit: format!("wave:{wave_id}"),
                    started_ms: merge_started_ms,
                    ended_ms: Some(merge_ended_ms),
                    wall_ms: merge_wall_ms,
                    cpu_user_ms: None,
                    cpu_sys_ms: None,
                    peak_rss_bytes: None,
                    io_bytes: None,
                    cache_hits: None,
                    cache_misses: None,
                    work_units_json: "[]".to_owned(),
                    replay_token: Some(sub.head_sha.clone()),
                });
                summary.conflicts.push(json!({
                    "repo": repo_name,
                    "wave_id": wave_id,
                    "submission_id": sub.submission_id,
                    "reason": reason,
                }));
            }

            let Some(tree_oid) = merged_tree else {
                self.store.update_wave(&wave_id, "conflict", None)?;
                continue;
            };

            let _ = self.store.insert_stage_span(&StageSpanInput {
                span_id: next_unique_id("span", &wave_id, "integrate"),
                job_id: None,
                repo: repo_name.clone(),
                diff_id: clean.first().map(|s| s.submission_id.clone()),
                wave_id: Some(wave_id.clone()),
                release_id: None,
                plane: MACHINE_PLANE1.to_owned(),
                stage: Plane1State::Integrating.as_str().to_owned(),
                unit: format!("wave:{wave_id}"),
                started_ms: merge_started_ms,
                ended_ms: Some(merge_ended_ms),
                wall_ms: merge_wall_ms,
                cpu_user_ms: None,
                cpu_sys_ms: None,
                peak_rss_bytes: None,
                io_bytes: None,
                cache_hits: None,
                cache_misses: None,
                work_units_json: "[]".to_owned(),
                replay_token: Some(tree_oid.clone()),
            });

            for sub in &clean {
                let (_, seq) = self.store.transition_submission(
                    &sub.submission_id,
                    Plane1State::Verifying,
                    &format!("verifying wave {wave_id}"),
                    None,
                    None,
                )?;
                self.events.publish(seq);
            }
            self.store.update_wave(&wave_id, "verifying", None)?;

            self.verify_and_land_batch(
                repo_name,
                repo_cfg,
                &wave_id,
                &base_main,
                &clean,
                Some((&tree_oid, &integrator_session, &integrator_model)),
                &mut summary,
            )?;
        }

        Ok(json!({
            "ok": true,
            "waves_landed": summary.waves_landed,
            "conflicts": summary.conflicts,
            "failed": summary.failed,
            "splits": summary.splits,
            "repairs": summary.repairs,
        }))
    }

    fn try_tier1_integrator(
        &self,
        repo_name: &str,
        repo_cfg: &Repo,
        sub: &SubmissionRow,
        merge_base: &str,
        ours_sha: &str,
        conflict_paths: &[String],
    ) -> Result<Option<(String, String, String)>> {
        let integrator_cmd = self.registry.effective_integrator_cmd(repo_cfg);
        if integrator_cmd.is_empty() {
            return Ok(None);
        }
        let guard = EphemeralCheckoutGuard::create(
            repo_name,
            &repo_cfg.path,
            "integrate",
            &sub.submission_id,
            ours_sha,
        )?;
        let env = vec![
            ("LOCAL_CI_ROLE", "integrator".to_owned()),
            ("LOCAL_CI_REPO", repo_name.to_owned()),
            ("LOCAL_CI_SUBMISSION_ID", sub.submission_id.clone()),
            ("LOCAL_CI_BASE_SHA", merge_base.to_owned()),
            ("LOCAL_CI_OURS_SHA", ours_sha.to_owned()),
            ("LOCAL_CI_THEIRS_SHA", sub.head_sha.clone()),
            ("LOCAL_CI_CONFLICT_PATHS", conflict_paths.join(",")),
            (
                "LOCAL_CI_EPHEMERAL_DIR",
                guard.path().to_string_lossy().into_owned(),
            ),
        ];
        if run_declarative_hook("integrator_cmd", integrator_cmd, guard.path(), &env).is_err() {
            return Ok(None);
        }
        // Reject leftover conflict markers.
        if vcs::git(guard.path(), &["diff", "--check"]).is_err() {
            return Ok(None);
        }
        let status = vcs::git(guard.path(), &["status", "--porcelain"])?;
        let tree_oid = if !status.trim().is_empty() {
            vcs::git(guard.path(), &["add", "-A"])?;
            vcs::git(guard.path(), &["write-tree"])?
        } else {
            let head = vcs::rev(guard.path(), "HEAD")?;
            if head == ours_sha {
                return Ok(None);
            }
            vcs::git(guard.path(), &["rev-parse", "HEAD^{tree}"])?
        };
        if !lower_hex(&tree_oid, 40) {
            return Ok(None);
        }
        let session = format!("tier1:{}", sub.submission_id);
        let model = std::env::var("LOCAL_CI_INTEGRATOR_MODEL")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "tier1-neutral-integrator".to_owned());
        let _ = self.emit_alert(
            repo_name,
            "arbiter_decision_landed",
            &json!({
                "repo": repo_name,
                "submission_id": sub.submission_id,
                "conflict_paths": conflict_paths,
                "resolved_tree": tree_oid,
                "integrator_session": session,
                "integrator_model": model,
            }),
        );
        Ok(Some((tree_oid, session, model)))
    }

    fn fold_batch_onto_base(
        &self,
        repo_name: &str,
        repo_cfg: &Repo,
        base_main: &str,
        batch: &[SubmissionRow],
    ) -> Result<FoldBatchResult> {
        let mut acc_commit = base_main.to_owned();
        let mut acc_tree: Option<String> = None;
        let mut clean = Vec::new();
        let mut conflicts = Vec::new();
        let mut integrator_session = default_integrator_session();
        let mut integrator_model = default_integrator_model();

        for sub in batch {
            if sub.head_sha == acc_commit {
                let tree = vcs::git(
                    &repo_cfg.path,
                    &["rev-parse", &format!("{acc_commit}^{{tree}}")],
                )?;
                acc_tree = Some(tree);
                clean.push(sub.clone());
                continue;
            }
            let merge_base = vcs::git(&repo_cfg.path, &["merge-base", &acc_commit, &sub.head_sha])
                .unwrap_or_else(|_| sub.base_sha.clone());
            let outcome = merge_three_way(
                &repo_cfg.path,
                &merge_base,
                &acc_commit,
                &sub.head_sha,
                repo_cfg.merge.as_ref(),
            )?;
            match outcome.tree {
                Some(tree_oid) => {
                    let msg = format!("local-ci: fold {}", sub.submission_id);
                    let next_commit = commit_tree(
                        &repo_cfg.path,
                        &tree_oid,
                        &[&acc_commit, &sub.head_sha],
                        &msg,
                    )?;
                    acc_commit = next_commit;
                    acc_tree = Some(tree_oid);
                    clean.push(sub.clone());
                }
                None => {
                    if let Ok(Some((resolved_tree, sess, model))) = self.try_tier1_integrator(
                        repo_name,
                        repo_cfg,
                        sub,
                        &merge_base,
                        &acc_commit,
                        &outcome.paths,
                    ) {
                        let msg = format!("local-ci: tier1 integrate {}", sub.submission_id);
                        let next_commit = commit_tree(
                            &repo_cfg.path,
                            &resolved_tree,
                            &[&acc_commit, &sub.head_sha],
                            &msg,
                        )?;
                        acc_commit = next_commit;
                        acc_tree = Some(resolved_tree);
                        integrator_session = sess;
                        integrator_model = model;
                        clean.push(sub.clone());
                    } else {
                        let reason = format_conflict_reason(
                            &outcome.paths,
                            outcome.reason.as_deref(),
                            &outcome.route,
                        );
                        conflicts.push((sub.clone(), reason));
                    }
                }
            }
        }

        Ok(FoldBatchResult {
            clean,
            merged_tree: acc_tree,
            conflicts,
            integrator_session,
            integrator_model,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn try_ephemeral_bugfix_repair(
        &self,
        repo_name: &str,
        repo_cfg: &Repo,
        wave_id: &str,
        current_main: &str,
        sub: &SubmissionRow,
        initial_candidate_sha: &str,
        initial_error: &str,
        integrator_session: &str,
        integrator_model: &str,
    ) -> Result<Result<VerifiedWave, String>> {
        let repair_cmd = self.registry.effective_repair_cmd(repo_cfg);
        if repair_cmd.is_empty() || !is_repair_eligible(sub) {
            return Ok(Err(initial_error.to_owned()));
        }

        let mut tracker = MonotoneRepairTracker::new(DEFAULT_MAX_REPAIR_ATTEMPTS);
        let mut current_fail_set = extract_failure_signatures(initial_error);
        if !matches!(
            tracker.record_fail_set(current_fail_set.clone()),
            RepairProgress::Improved { .. }
        ) {
            return Ok(Err(initial_error.to_owned()));
        }

        let mut current_sha = initial_candidate_sha.to_owned();
        let mut last_error = initial_error.to_owned();

        loop {
            let attempt = tracker.attempts() + 1;
            let guard = EphemeralCheckoutGuard::create(
                repo_name,
                &repo_cfg.path,
                "repair",
                &format!("{}:{attempt}", sub.submission_id),
                &current_sha,
            )?;
            let sigs_json = serde_json::to_string(&current_fail_set)?;
            let env = vec![
                ("LOCAL_CI_ROLE", "repair".to_owned()),
                ("LOCAL_CI_REPO", repo_name.to_owned()),
                ("LOCAL_CI_SUBMISSION_ID", sub.submission_id.clone()),
                ("LOCAL_CI_CANDIDATE_SHA", current_sha.clone()),
                ("LOCAL_CI_FAIL_SIGNATURES", sigs_json),
                ("LOCAL_CI_REPAIR_ATTEMPT", attempt.to_string()),
                (
                    "LOCAL_CI_EPHEMERAL_DIR",
                    guard.path().to_string_lossy().into_owned(),
                ),
            ];
            if let Err(hook_err) =
                run_declarative_hook("repair_cmd", repair_cmd, guard.path(), &env)
            {
                return Ok(Err(format!(
                    "{last_error} (ephemeral repair attempt {attempt} failed: {hook_err:#})"
                )));
            }
            let status = vcs::git(guard.path(), &["status", "--porcelain"])?;
            let repaired_tree = if !status.trim().is_empty() {
                vcs::git(guard.path(), &["add", "-A"])?;
                vcs::git(guard.path(), &["write-tree"])?
            } else {
                let head = vcs::rev(guard.path(), "HEAD")?;
                if head == current_sha {
                    return Ok(Err(format!(
                        "{last_error} (ephemeral repair attempt {attempt} produced no changes)"
                    )));
                }
                vcs::git(guard.path(), &["rev-parse", "HEAD^{tree}"])?
            };
            drop(guard);

            let repair_msg = format!(
                "{}Repair-Attempt: {attempt}\n",
                build_wave_commit_message(
                    wave_id,
                    std::slice::from_ref(sub),
                    integrator_session,
                    integrator_model,
                )
            );
            let mut parents: Vec<&str> = vec![current_main];
            if sub.head_sha != current_main {
                parents.push(&sub.head_sha);
            }
            let next_candidate =
                commit_tree(&repo_cfg.path, &repaired_tree, &parents, &repair_msg)?;

            match self.verify_wave_candidate(
                repo_name,
                repo_cfg,
                wave_id,
                current_main,
                &next_candidate,
                &repaired_tree,
            ) {
                Ok(mut verified) => {
                    verified.repaired = true;
                    return Ok(Ok(verified));
                }
                Err(next_err) => {
                    last_error = format!("{next_err:#}");
                    current_sha = next_candidate;
                    let next_sigs = extract_failure_signatures(&last_error);
                    match tracker.record_fail_set(next_sigs.clone()) {
                        RepairProgress::Improved { .. } => {
                            current_fail_set = next_sigs;
                        }
                        RepairProgress::StalledCycle => {
                            return Ok(Err(format!(
                                "{last_error} (monotone repair halted: cycle detected in Seen failure signatures)"
                            )));
                        }
                        RepairProgress::StalledNonMonotone => {
                            return Ok(Err(format!(
                                "{last_error} (monotone repair halted: failure set not strict subset)"
                            )));
                        }
                        RepairProgress::Exhausted => {
                            return Ok(Err(format!(
                                "{last_error} (monotone repair halted: max attempts exhausted)"
                            )));
                        }
                        RepairProgress::Passed => unreachable!(),
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_and_land_batch(
        &self,
        repo_name: &str,
        repo_cfg: &Repo,
        wave_id: &str,
        expected_base: &str,
        batch: &[SubmissionRow],
        premerged: Option<(&str, &str, &str)>,
        summary: &mut Plane1Summary,
    ) -> Result<()> {
        let current_main =
            vcs::read_git_ref_main(&repo_cfg.path).or_else(|_| vcs::rev(&repo_cfg.path, MAIN))?;

        let (active_batch, tree_oid, integrator_session, integrator_model) = match premerged {
            Some((tree, sess, model)) if current_main == expected_base => (
                batch.to_vec(),
                tree.to_owned(),
                sess.to_owned(),
                model.to_owned(),
            ),
            _ => {
                let FoldBatchResult {
                    clean,
                    merged_tree,
                    conflicts,
                    integrator_session,
                    integrator_model,
                } = self.fold_batch_onto_base(repo_name, repo_cfg, &current_main, batch)?;
                for (sub, reason) in conflicts {
                    let (_, seq) = self.store.transition_submission(
                        &sub.submission_id,
                        Plane1State::Quarantined,
                        &reason,
                        None,
                        None,
                    )?;
                    self.events.publish(seq);
                    summary.conflicts.push(json!({
                        "repo": repo_name,
                        "wave_id": wave_id,
                        "submission_id": sub.submission_id,
                        "reason": reason,
                    }));
                }
                match merged_tree {
                    Some(t) => (clean, t, integrator_session, integrator_model),
                    None => {
                        self.store.update_wave(wave_id, "conflict", None)?;
                        return Ok(());
                    }
                }
            }
        };

        let mut parents: Vec<&str> = Vec::with_capacity(active_batch.len() + 1);
        parents.push(&current_main);
        for sub in &active_batch {
            if sub.head_sha != current_main && !parents.contains(&sub.head_sha.as_str()) {
                parents.push(&sub.head_sha);
            }
        }
        let commit_msg = build_wave_commit_message(
            wave_id,
            &active_batch,
            &integrator_session,
            &integrator_model,
        );
        let candidate_sha = commit_tree(&repo_cfg.path, &tree_oid, &parents, &commit_msg)?;

        let verify_started_ms = now_ms();
        let verify_timer = Instant::now();
        let mut verify_res = self.verify_wave_candidate(
            repo_name,
            repo_cfg,
            wave_id,
            &current_main,
            &candidate_sha,
            &tree_oid,
        );
        if let Err(err) = verify_res {
            if active_batch.len() == 1 {
                match self.try_ephemeral_bugfix_repair(
                    repo_name,
                    repo_cfg,
                    wave_id,
                    &current_main,
                    &active_batch[0],
                    &candidate_sha,
                    &format!("{err:#}"),
                    &integrator_session,
                    &integrator_model,
                )? {
                    Ok(repaired_verified) => {
                        summary.repairs += 1;
                        verify_res = Ok(repaired_verified);
                    }
                    Err(repair_reason) => {
                        verify_res = Err(anyhow::anyhow!("{repair_reason}"));
                    }
                }
            } else {
                verify_res = Err(err);
            }
        }
        let verify_ended_ms = now_ms();
        let verify_wall_ms = verify_timer.elapsed().as_millis() as u64;

        let (span_job_id, cpu_user_ms, peak_rss_bytes, cache_hits, work_units_json, replay_token) =
            match &verify_res {
                Ok(verified) => {
                    let (cpu, verdict_rss, hits) = verified
                        .report
                        .as_ref()
                        .map(verdict::Envelope::resource_totals)
                        .unwrap_or((None, None, None));
                    let rss = match (verified.cgroup_peak_bytes, verdict_rss) {
                        (Some(cg), Some(v)) => Some(cg.max(v)),
                        (Some(cg), None) => Some(cg),
                        (None, Some(v)) => Some(v),
                        (None, None) => None,
                    };
                    let wu = verified
                        .report
                        .as_ref()
                        .and_then(|g| g.work_units_json().ok())
                        .unwrap_or_else(|| "[]".to_owned());
                    let tok = verified
                        .report
                        .as_ref()
                        .and_then(|g| g.replay_token().map(str::to_owned))
                        .unwrap_or_else(|| verified.candidate_sha.clone());
                    (Some(verified.job.job_id), cpu, rss, hits, wu, tok)
                }
                Err(_) => (
                    None,
                    None,
                    None,
                    None,
                    "[]".to_owned(),
                    candidate_sha.clone(),
                ),
            };

        let _ = self.store.insert_stage_span(&StageSpanInput {
            span_id: next_unique_id("span", wave_id, "verify"),
            job_id: span_job_id,
            repo: repo_name.to_owned(),
            diff_id: active_batch.first().map(|s| s.submission_id.clone()),
            wave_id: Some(wave_id.to_owned()),
            release_id: None,
            plane: MACHINE_PLANE1.to_owned(),
            stage: Plane1State::Verifying.as_str().to_owned(),
            unit: format!("wave:{wave_id}"),
            started_ms: verify_started_ms,
            ended_ms: Some(verify_ended_ms),
            wall_ms: verify_wall_ms,
            cpu_user_ms,
            cpu_sys_ms: None,
            peak_rss_bytes,
            io_bytes: None,
            cache_hits,
            cache_misses: None,
            work_units_json,
            replay_token: Some(replay_token),
        });

        match verify_res {
            Ok(verified) => {
                let final_candidate = verified.candidate_sha.clone();
                let final_tree = verified.tree_oid.clone();
                let pub_started_ms = now_ms();
                let pub_timer = Instant::now();
                for sub in &active_batch {
                    let (_, seq) = self.store.transition_submission(
                        &sub.submission_id,
                        Plane1State::Publishing,
                        &format!("publishing wave {wave_id}"),
                        None,
                        None,
                    )?;
                    self.events.publish(seq);
                }

                // Persist WAL publishing intent BEFORE pushing or advancing any ref!
                self.store.record_publishing_intent(&WavePublishIntent {
                    wave_id: wave_id.to_owned(),
                    repo: repo_name.to_owned(),
                    base_sha: current_main.clone(),
                    candidate_sha: final_candidate.clone(),
                    tree_sha: final_tree.clone(),
                    policy_sha256: verified.policy_sha256.clone(),
                    job_id: Some(verified.job.job_id),
                    created_ms: pub_started_ms,
                })?;

                // Remote --force-with-lease CAS push (if origin exists) + local CAS update-ref.
                let pushed_remote =
                    match cas_publish_main(&repo_cfg.path, &current_main, &final_candidate) {
                        Ok(remote_flag) => remote_flag,
                        Err(cas_err) => {
                            for sub in &active_batch {
                                let (_, seq) = self.store.transition_submission(
                                    &sub.submission_id,
                                    Plane1State::Quarantined,
                                    &format!("publish CAS failed: {cas_err:#}"),
                                    None,
                                    None,
                                )?;
                                self.events.publish(seq);
                            }
                            self.store.update_wave(wave_id, "failed", None)?;
                            self.store.clear_publishing_intent(wave_id)?;
                            return Err(cas_err).context("compare-and-swap on refs/heads/main");
                        }
                    };

                let primary_sub_id = active_batch
                    .first()
                    .map(|s| s.submission_id.clone())
                    .unwrap_or_else(|| format!("sha:{final_candidate}"));
                let job_id = self.promote_prepared_wave(
                    repo_name,
                    repo_cfg,
                    &verified.job,
                    &primary_sub_id,
                    verified.report,
                    verified.full_gate,
                )?;

                let pub_ended_ms = now_ms();
                let pub_wall_ms = pub_timer.elapsed().as_millis() as u64;
                let _ = self.store.insert_stage_span(&StageSpanInput {
                    span_id: next_unique_id("span", wave_id, "publish"),
                    job_id: Some(job_id),
                    repo: repo_name.to_owned(),
                    diff_id: Some(primary_sub_id),
                    wave_id: Some(wave_id.to_owned()),
                    release_id: None,
                    plane: MACHINE_PLANE1.to_owned(),
                    stage: Plane1State::Publishing.as_str().to_owned(),
                    unit: format!("wave:{wave_id}"),
                    started_ms: pub_started_ms,
                    ended_ms: Some(pub_ended_ms),
                    wall_ms: pub_wall_ms,
                    cpu_user_ms: None,
                    cpu_sys_ms: None,
                    peak_rss_bytes: None,
                    io_bytes: None,
                    cache_hits: None,
                    cache_misses: None,
                    work_units_json: "[]".to_owned(),
                    replay_token: Some(final_candidate.clone()),
                });

                let mut landed_ids = Vec::with_capacity(active_batch.len());
                for sub in &active_batch {
                    mark_landed(
                        &self.store,
                        Some(&self.events),
                        repo_name,
                        repo_cfg,
                        &sub.submission_id,
                        &final_candidate,
                    )?;
                    landed_ids.push(sub.submission_id.clone());
                }

                self.store
                    .update_wave(wave_id, "landed", Some(&final_candidate))?;
                self.store.clear_publishing_intent(wave_id)?;
                let seq = self.store.emit_event(
                    repo_name,
                    "wave.landed",
                    &json!({
                        "wave_id": wave_id,
                        "repo": repo_name,
                        "base_sha": current_main,
                        "head_sha": final_candidate,
                        "job_id": job_id,
                        "submission_ids": landed_ids,
                        "pushed_remote": pushed_remote,
                        "repaired": verified.repaired,
                    }),
                    false,
                )?;
                self.events.publish(seq);

                summary.waves_landed.push(json!({
                    "repo": repo_name,
                    "wave_id": wave_id,
                    "head_sha": final_candidate,
                    "job_id": job_id,
                    "submission_ids": landed_ids,
                    "pushed_remote": pushed_remote,
                    "repaired": verified.repaired,
                }));
                Ok(())
            }
            Err(err) if active_batch.len() <= 1 => {
                let err_str = format!("{err:#}");
                if err_str.contains("InfraError") || err_str.contains("Stalled") {
                    let _ = self.emit_alert(
                        repo_name,
                        "daemon_or_infra_deadlock",
                        &json!({
                            "repo": repo_name,
                            "wave_id": wave_id,
                            "reason": err_str,
                        }),
                    );
                }
                let reason = format!("verification failed: {err_str}");
                for sub in &active_batch {
                    let (_, seq) = self.store.transition_submission(
                        &sub.submission_id,
                        Plane1State::Quarantined,
                        &reason,
                        None,
                        None,
                    )?;
                    self.events.publish(seq);
                    summary.failed.push(json!({
                        "repo": repo_name,
                        "wave_id": wave_id,
                        "submission_id": sub.submission_id,
                        "reason": reason,
                    }));
                }
                self.store.update_wave(wave_id, "failed", None)?;
                let seq = self.store.emit_event(
                    repo_name,
                    "wave.failed",
                    &json!({
                        "wave_id": wave_id,
                        "repo": repo_name,
                        "reason": reason,
                    }),
                    false,
                )?;
                self.events.publish(seq);
                Ok(())
            }
            Err(err) => {
                // Deterministic binary split: isolate left half vs right half!
                summary.splits += 1;
                self.store.update_wave(wave_id, "split", None)?;
                let seq = self.store.emit_event(
                    repo_name,
                    "wave.split",
                    &json!({
                        "wave_id": wave_id,
                        "repo": repo_name,
                        "count": active_batch.len(),
                        "reason": format!("{err:#}"),
                    }),
                    false,
                )?;
                self.events.publish(seq);

                let mid = active_batch.len() / 2;
                let (left, right) = active_batch.split_at(mid);

                let left_ids: Vec<String> = left.iter().map(|s| s.submission_id.clone()).collect();
                let left_wave_id = next_unique_id("wave", repo_name, &format!("{wave_id}:L"));
                self.store.create_wave(
                    &left_wave_id,
                    repo_name,
                    &current_main,
                    "verifying",
                    &left_ids,
                )?;
                self.verify_and_land_batch(
                    repo_name,
                    repo_cfg,
                    &left_wave_id,
                    &current_main,
                    left,
                    None,
                    summary,
                )?;

                let after_left_main = vcs::read_git_ref_main(&repo_cfg.path)
                    .or_else(|_| vcs::rev(&repo_cfg.path, MAIN))?;
                let right_ids: Vec<String> =
                    right.iter().map(|s| s.submission_id.clone()).collect();
                let right_wave_id = next_unique_id("wave", repo_name, &format!("{wave_id}:R"));
                self.store.create_wave(
                    &right_wave_id,
                    repo_name,
                    &after_left_main,
                    "verifying",
                    &right_ids,
                )?;
                self.verify_and_land_batch(
                    repo_name,
                    repo_cfg,
                    &right_wave_id,
                    &after_left_main,
                    right,
                    None,
                    summary,
                )?;
                Ok(())
            }
        }
    }

    /// Runs Plane 1 candidate verification inside `bwrap --unshare-net` via the
    /// `Prepare -> RecordLanding` path, sealing any required artifacts/publish outputs
    /// and issuing a signed `.prepared` receipt bound to the real `job_id`.
    fn verify_wave_candidate(
        &self,
        repo_name: &str,
        repo_cfg: &Repo,
        wave_id: &str,
        base_main: &str,
        candidate_sha: &str,
        tree_oid: &str,
    ) -> Result<VerifiedWave> {
        let files = vcs::verification_files(&repo_cfg.path, candidate_sha, self.owner)?;
        let policy_sha256 = digest(&serde_json::to_vec(&(self.policy(repo_cfg)?, files))?);

        let pin_ref = format!("refs/land-queue/candidates/{wave_id}");
        let _pin_guard = TempPinGuard::create(&repo_cfg.path, pin_ref.clone(), candidate_sha)?;

        // Reserve a real Preparation job in the ledger so job_id is unique and matches
        // ci.verdict.v1.json and Prepare -> RecordLanding promotion!
        let (job, prior_seal, full_gate) = {
            let _guard = self.admission[repo_name].lock().unwrap();
            let (prior_sha, prior_job_id) = {
                let ledger = self.ledger.lock().unwrap();
                let last_tip = ledger
                    .landings
                    .iter()
                    .rev()
                    .find(|entry| entry.repo == repo_name)
                    .map(|entry| entry.after.clone());
                let prior_job = ledger
                    .jobs
                    .iter()
                    .rev()
                    .find(|j| {
                        !j.is_prepare_candidate()
                            && j.identity.revision.scope == Scope::Landed
                            && j.identity.revision.repo == repo_name
                    })
                    .map(|j| j.job_id);
                let effective_prior = match last_tip {
                    Some(prev) if prev != candidate_sha => prev,
                    _ => base_main.to_owned(),
                };
                (effective_prior, prior_job)
            };
            let revision = Revision {
                repo: repo_name.to_owned(),
                scope: Scope::Landed,
                git_ref: MAIN.to_owned(),
                sha: candidate_sha.to_owned(),
                tree: tree_oid.to_owned(),
                prior_sha,
                policy_sha256: policy_sha256.clone(),
            };
            let mut prior = self.prior_seal(&revision);
            if prior.job_id != prior_job_id {
                prior = runner::PriorSeal::default();
            }
            let full_gate = !prior.passed;
            let prep = Preparation::new_candidate(pin_ref.clone(), prior_job_id, prior.clone());
            let job = self.mutate(|ledger| {
                let mut job = ledger.enqueue(&self.data, revision, None, Some(prep))?;
                job.state = State::Running;
                ledger.jobs[(job.job_id - 1) as usize].state = State::Running;
                Ok(job)
            })?;
            (job, prior, full_gate)
        };

        let job_dir = self.data.join("jobs").join(job.job_id.to_string());
        fs::create_dir_all(&job_dir)?;
        let src = job_dir.join("src");
        let out = job_dir.join("out");
        fs::create_dir_all(&out)?;
        runner::create_scratch(&job_dir, self.builder)?;

        let checkout_res: Result<()> = (|| {
            vcs::checked(
                vcs::git_command(Path::new("/"))
                    .args(["clone", "--no-local", "--no-checkout", "--"])
                    .arg(&repo_cfg.path)
                    .arg(&src),
            )?;
            vcs::git(
                &src,
                &[
                    "fetch",
                    "--no-tags",
                    "--no-auto-maintenance",
                    "origin",
                    &pin_ref,
                ],
            )?;
            vcs::git(&src, &["checkout", "--detach", candidate_sha])?;
            ensure!(
                vcs::rev(&src, "HEAD")? == candidate_sha,
                "wave checkout SHA mismatch"
            );
            Ok(())
        })();
        if let Err(err) = checkout_res {
            let _ = runner::cleanup(&self.data, job.job_id);
            let _ = self.mark_wave_prep_failed(&job, &format!("{err:#}"));
            return Err(err);
        }

        let (target, lease) = match gc::target(&self.data, &src, &job.identity.revision)
            .and_then(|target| gc::acquire_blocking(&target).map(|lease| (target, lease)))
        {
            Ok(pair) => pair,
            Err(err) => {
                let _ = runner::cleanup(&self.data, job.job_id);
                let _ = self.mark_wave_prep_failed(&job, &format!("{err:#}"));
                return Err(err);
            }
        };

        let exec_res = (|| -> Result<runner::SandboxedWaveOutput> {
            let mut verify_identity = job.identity.clone();
            verify_identity.revision.prior_sha = base_main.to_owned();
            let steps = runner::steps(repo_cfg, &verify_identity);
            ensure!(!steps.is_empty(), "missing check steps for {repo_name}");
            let plan = verdict::Plan::for_job(repo_cfg, &job.identity)?;
            let mut req_env = repo_cfg.env.clone();
            req_env.insert("LOCAL_CI_PLANE".to_owned(), "1".to_owned());
            let req = runner::Request {
                job_id: job.job_id,
                preparing: true,
                identity: job.identity.clone(),
                target: target.clone(),
                steps,
                prior: prior_seal.clone(),
                pnpm: repo_cfg.pnpm,
                incremental: repo_cfg.incremental,
                network_fetch: repo_cfg.network_fetch.clone(),
                verification: plan,
                env: req_env,
                artifacts: repo_cfg.artifacts.clone(),
            };

            let layout = RuntimeLayout {
                mode: self.trust_mode,
                data: self.data.clone(),
                etc: self.etc.clone(),
                socket: PathBuf::from(crate::config::SOCKET),
                bin: self.bin.clone(),
            };

            runner::execute_wave_sandboxed(&layout, &job_dir, &req, self.owner.is_some())
        })();
        let seal_res = exec_res.and_then(|wave_out| {
            let artifacts = if let Some(spec) = &repo_cfg.artifacts {
                Some(runner::seal(
                    &self.data,
                    job.job_id,
                    self.builder,
                    &prior_seal,
                    spec,
                )?)
            } else {
                None
            };
            if let Some(publish) = &repo_cfg.publish {
                if !publish.dirs.is_empty() || !publish.required_files.is_empty() {
                    crate::deploy::seal(&job_dir, self.builder, publish)?;
                }
            }
            Ok((wave_out, artifacts))
        });

        let _ = gc::revoke(&lease);
        drop(lease);

        match seal_res {
            Ok((wave_out, artifacts)) => {
                let runner::SandboxedWaveOutput {
                    report,
                    cgroup_peak_bytes,
                } = wave_out;
                let require_artifacts = repo_cfg.requires_sealed_artifacts(Scope::Landed);
                let binding = job.binding(&self.data, Verdict::Passed)?;
                let proof = Receipt::issue(
                    &self.key,
                    &job.identity,
                    Verdict::Passed,
                    artifacts,
                    require_artifacts,
                    crate::receipt::Evidence {
                        preparation: binding,
                        job_id: job.job_id,
                        runner_binary_sha256: self.binary.clone(),
                        gate: report.clone(),
                    },
                )?;
                let proof_bytes = serde_json::to_vec(&proof)?;
                publish_evidence(&self.path(&job), &proof_bytes)?;
                let passed_job = self.mutate(|ledger| {
                    let record = &mut ledger.jobs[(job.job_id - 1) as usize];
                    record.state = State::Passed;
                    Ok(record.clone())
                })?;
                let _ = runner::cleanup(&self.data, job.job_id);
                Ok(VerifiedWave {
                    job: passed_job,
                    report,
                    cgroup_peak_bytes,
                    full_gate,
                    policy_sha256,
                    repaired: false,
                    candidate_sha: candidate_sha.to_owned(),
                    tree_oid: tree_oid.to_owned(),
                })
            }
            Err(err) => {
                let _ = runner::cleanup(&self.data, job.job_id);
                let _ = self.mark_wave_prep_failed(&job, &format!("{err:#}"));
                Err(err)
            }
        }
    }

    fn mark_wave_prep_failed(&self, job: &Job, reason: &str) -> Result<()> {
        self.mutate(|ledger| {
            let record = &mut ledger.jobs[(job.job_id - 1) as usize];
            if record.state == State::Running {
                record.state = State::Failed;
                record.reason = reason.to_owned();
                record.failure(None);
            }
            Ok(())
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn promote_prepared_wave(
        &self,
        repo_name: &str,
        repo_cfg: &Repo,
        prep_job: &Job,
        diff_id: &str,
        report: Option<verdict::Envelope>,
        full_gate: bool,
    ) -> Result<u64> {
        let _guard = self.admission[repo_name].lock().unwrap();
        let mirror = vcs::mirror_path(&self.data, repo_name);
        let _ = vcs::mirror(&mirror, repo_cfg, self.owner);
        let rev = &prep_job.identity.revision;
        let provenance = self.read_commit_provenance(repo_name, &rev.sha);
        let ts_ms = now_ms();
        let mode_str = match report.as_ref() {
            Some(gate) => gate.resolved_mode(full_gate),
            None => "full",
        };
        let verdict_blob_sha256 = report.as_ref().and_then(|g| g.blob_sha256().ok());
        let plane1_stage_summary_json = report
            .as_ref()
            .and_then(|g| g.plane1_stage_summary_json(ts_ms).ok())
            .unwrap_or_else(|| "{}".to_owned());
        let work_units_json = report
            .as_ref()
            .and_then(|g| g.work_units_json().ok())
            .unwrap_or_else(|| "[]".to_owned());

        let prepared_receipt = self.read_receipt(prep_job)?;
        let binding = prep_job
            .binding(&self.data, Verdict::Passed)?
            .context("missing wave preparation binding")?;
        let require_artifacts = repo_cfg.requires_sealed_artifacts(Scope::Landed);
        let promoted_receipt =
            prepared_receipt.promote(&self.key, &prep_job.identity, require_artifacts, &binding)?;
        let proof_bytes = serde_json::to_vec(&promoted_receipt)?;

        self.mutate(|ledger| {
            let record = &mut ledger.jobs[(prep_job.job_id - 1) as usize];
            record.promote_disposition()?;
            let path = self.path(record);
            if !path.try_exists()? {
                publish_evidence(&path, &proof_bytes)?;
            }
            if !ledger
                .landings
                .iter()
                .any(|l| l.repo == repo_name && l.after == rev.sha)
            {
                ledger.landings.push(Landing {
                    repo: repo_name.to_owned(),
                    before: rev.prior_sha.clone(),
                    after: rev.sha.clone(),
                    job_id: record.job_id,
                });
            }
            let receipt_sha256 = digest(&proof_bytes);
            if let Ok(seq) = self.store.index_receipt(&ReceiptIndexInput {
                receipt_sha256,
                diff_id: Some(diff_id.to_owned()),
                repo: repo_name.to_owned(),
                git_sha: rev.sha.clone(),
                tree_sha: rev.tree.clone(),
                prior_sha: rev.prior_sha.clone(),
                job_id: record.job_id,
                run_id: record.identity.run_id,
                attempt: record.identity.attempt,
                mode: mode_str.to_owned(),
                verdict: "passed".to_owned(),
                runner_binary_sha256: self.binary.clone(),
                verification_policy_sha256: rev.policy_sha256.clone(),
                author_provenance_json: provenance.author_provenance_json,
                integrator_provenance_json: provenance.integrator_provenance_json,
                provenance_status: Some(provenance.provenance_status),
                issued_ms: ts_ms,
                verified_ms: Some(ts_ms),
                verdict_blob_sha256,
                plane1_stage_summary_json,
                work_units_json,
            }) {
                self.events.publish(seq);
            }
            Ok(record.job_id)
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn record_wave_receipt_fallback(
        &self,
        repo_name: &str,
        repo_cfg: &Repo,
        base_main: &str,
        candidate_sha: &str,
        tree_oid: &str,
        policy_sha256: &str,
        diff_id: &str,
        report: Option<verdict::Envelope>,
        full_gate: bool,
    ) -> Result<u64> {
        let _guard = self.admission[repo_name].lock().unwrap();
        let mirror = vcs::mirror_path(&self.data, repo_name);
        let _ = vcs::mirror(&mirror, repo_cfg, self.owner);
        let provenance = self.read_commit_provenance(repo_name, candidate_sha);
        let ts_ms = now_ms();
        let mode_str = match report.as_ref() {
            Some(gate) => gate.resolved_mode(full_gate),
            None => "full",
        };
        let verdict_blob_sha256 = report.as_ref().and_then(|g| g.blob_sha256().ok());
        let plane1_stage_summary_json = report
            .as_ref()
            .and_then(|g| g.plane1_stage_summary_json(ts_ms).ok())
            .unwrap_or_else(|| "{}".to_owned());
        let work_units_json = report
            .as_ref()
            .and_then(|g| g.work_units_json().ok())
            .unwrap_or_else(|| "[]".to_owned());

        self.mutate(|ledger| {
            let last_tip = ledger
                .landings
                .iter()
                .rev()
                .find(|entry| entry.repo == repo_name)
                .map(|entry| entry.after.clone());
            let prior_sha = match last_tip {
                Some(prev) if prev != candidate_sha => prev,
                _ => base_main.to_owned(),
            };
            let revision = Revision {
                repo: repo_name.to_owned(),
                scope: Scope::Landed,
                git_ref: MAIN.to_owned(),
                sha: candidate_sha.to_owned(),
                tree: tree_oid.to_owned(),
                prior_sha: prior_sha.clone(),
                policy_sha256: policy_sha256.to_owned(),
            };
            let mut job = ledger.enqueue(&self.data, revision, None, None)?;
            job.state = State::Passed;
            ledger.jobs[(job.job_id - 1) as usize].state = State::Passed;
            ledger.landings.push(Landing {
                repo: repo_name.to_owned(),
                before: prior_sha.clone(),
                after: candidate_sha.to_owned(),
                job_id: job.job_id,
            });
            let proof = Receipt::issue(
                &self.key,
                &job.identity,
                Verdict::Passed,
                None,
                false,
                crate::receipt::Evidence {
                    preparation: None,
                    job_id: job.job_id,
                    runner_binary_sha256: self.binary.clone(),
                    gate: report,
                },
            )?;
            let proof_bytes = serde_json::to_vec(&proof)?;
            publish_evidence(&self.path(&job), &proof_bytes)?;
            let receipt_sha256 = digest(&proof_bytes);
            if let Ok(seq) = self.store.index_receipt(&ReceiptIndexInput {
                receipt_sha256,
                diff_id: Some(diff_id.to_owned()),
                repo: repo_name.to_owned(),
                git_sha: candidate_sha.to_owned(),
                tree_sha: tree_oid.to_owned(),
                prior_sha,
                job_id: job.job_id,
                run_id: job.identity.run_id,
                attempt: job.identity.attempt,
                mode: mode_str.to_owned(),
                verdict: "passed".to_owned(),
                runner_binary_sha256: self.binary.clone(),
                verification_policy_sha256: policy_sha256.to_owned(),
                author_provenance_json: provenance.author_provenance_json,
                integrator_provenance_json: provenance.integrator_provenance_json,
                provenance_status: Some(provenance.provenance_status),
                issued_ms: ts_ms,
                verified_ms: Some(ts_ms),
                verdict_blob_sha256,
                plane1_stage_summary_json,
                work_units_json,
            }) {
                self.events.publish(seq);
            }
            Ok(job.job_id)
        })
    }

    /// Plane 2 coalescing release processor:
    /// - Enforces cryptographic `verify_plane2_release()` BEFORE executing any Plane 2 command.
    /// - Executes real `Building -> Rehearsing -> Diffing -> CuttingOver -> Live` stages
    ///   inside `local-ci-release.slice`.
    /// - Supports pre-cutover supersession when a newer `wave.landed` tip arrives.
    /// - On coalesced failure over `(deployed_sha..tip]`, runs binary search to isolate the
    ///   culprit commit, submits a clean `repair_eligible = false` auto-revert into Plane 1,
    ///   and trips a scoped `ReleaseBreaker` if revert fails or threshold is reached.
    pub fn process_pending_releases(&self) -> Result<Value> {
        let _release = self.release_lock.lock().unwrap();
        let mut releases_live = Vec::new();
        let mut releases_reverted = Vec::new();
        let mut releases_superseded = Vec::new();
        let mut held_by_breaker = Vec::new();
        let mut rejected_unauthorized = Vec::new();

        for (repo_name, repo_cfg) in &self.registry.repos {
            for _attempt in 0..8 {
                let ro = self.store.open_readonly()?;
                if ro
                    .repo_controls(Some(repo_name))?
                    .first()
                    .is_some_and(|c| c.paused)
                {
                    break;
                }
                let pending = ro.list_pending_release_submissions(repo_name)?;
                if pending.is_empty() {
                    break;
                }
                let active_breakers = ro.list_breakers(Some(repo_name), true)?;
                if !active_breakers.is_empty() {
                    let fixes_any = pending.iter().any(|sub| {
                        sub.fixes_breaker_id.as_ref().is_some_and(|fix_id| {
                            active_breakers.iter().any(|b| &b.breaker_id == fix_id)
                        })
                    });
                    if !fixes_any {
                        let breaker_ids: Vec<String> = active_breakers
                            .iter()
                            .map(|b| b.breaker_id.clone())
                            .collect();
                        held_by_breaker.push(json!({
                            "repo": repo_name,
                            "breaker_ids": breaker_ids,
                            "pending_count": pending.len(),
                        }));
                        break;
                    }
                }

                let deployed_from_sha = ro
                    .latest_live_release(repo_name)?
                    .map(|r| r.target_sha)
                    .or_else(|| pending.first().map(|s| s.base_sha.clone()));
                drop(ro);

                let submission_ids: Vec<String> =
                    pending.iter().map(|s| s.submission_id.clone()).collect();
                let newest = pending.last().unwrap();
                let target_sha = newest
                    .terminal_sha
                    .clone()
                    .unwrap_or_else(|| newest.head_sha.clone());
                let latest_wave_id = newest.wave_id.clone();
                let primary_diff_id = Some(newest.submission_id.clone());

                // MANDATORY cryptographic Ed25519 Plane 2 verification BEFORE running any command!
                if let Err(auth_err) = self.verify_plane2_release(repo_name, &target_sha) {
                    let reason = format!("{auth_err:#}");
                    let seq = self.store.emit_event(
                        repo_name,
                        "release.unauthorized",
                        &json!({
                            "repo": repo_name,
                            "target_sha": target_sha,
                            "reason": reason,
                        }),
                        false,
                    )?;
                    self.events.publish(seq);
                    rejected_unauthorized.push(json!({
                        "repo": repo_name,
                        "target_sha": target_sha,
                        "reason": reason,
                    }));
                    break;
                }

                let release_id = next_unique_id("rel", repo_name, &target_sha);
                let coalesce_started_ms = now_ms();
                let (_, seq) = self.store.create_release(
                    &release_id,
                    repo_name,
                    &target_sha,
                    deployed_from_sha.as_deref(),
                    submission_ids.len() as u64,
                    Some(&self.binary),
                )?;
                self.events.publish(seq);
                let coalesce_ended_ms = now_ms();

                let mut stage_summary = Vec::new();
                let record_p2_span =
                    |stage: Plane2State,
                     started_ms: u64,
                     ended_ms: u64,
                     wall_ms: u64,
                     summary: &mut Vec<Value>| {
                        let _ = self.store.insert_stage_span(&StageSpanInput {
                            span_id: next_unique_id("span", &release_id, stage.as_str()),
                            job_id: None,
                            repo: repo_name.clone(),
                            diff_id: primary_diff_id.clone(),
                            wave_id: latest_wave_id.clone(),
                            release_id: Some(release_id.clone()),
                            plane: MACHINE_PLANE2.to_owned(),
                            stage: stage.as_str().to_owned(),
                            unit: format!("release:{release_id}"),
                            started_ms,
                            ended_ms: Some(ended_ms),
                            wall_ms,
                            cpu_user_ms: None,
                            cpu_sys_ms: None,
                            peak_rss_bytes: None,
                            io_bytes: None,
                            cache_hits: None,
                            cache_misses: None,
                            work_units_json: "[]".to_owned(),
                            replay_token: Some(target_sha.clone()),
                        });
                        summary.push(json!({
                            "stage_id": stage.as_str(),
                            "started_ms": started_ms,
                            "ended_ms": ended_ms,
                            "wall_ms": wall_ms,
                        }));
                    };

                record_p2_span(
                    Plane2State::Coalescing,
                    coalesce_started_ms,
                    coalesce_ended_ms,
                    coalesce_ended_ms.saturating_sub(coalesce_started_ms),
                    &mut stage_summary,
                );

                // Checkout exact target_sha into an ephemeral worktree so Building/Rehearsing/
                // Diffing/CuttingOver always execute against the exact verified target commit!
                let release_guard = EphemeralCheckoutGuard::create(
                    repo_name,
                    &repo_cfg.path,
                    "release",
                    &release_id,
                    &target_sha,
                )?;

                // Pre-cutover stages: Building -> Rehearsing -> Diffing.
                let mut superseded_before_cutover = false;
                let mut stage_failure: Option<(Plane2State, anyhow::Error)> = None;

                for stage in [
                    Plane2State::Building,
                    Plane2State::Rehearsing,
                    Plane2State::Diffing,
                ] {
                    // Check if cancelled externally before advancing.
                    if let Ok(Some(cur)) = self.store.open_readonly()?.get_release(&release_id) {
                        if cur.stage.is_terminal() {
                            stage_failure = Some((
                                stage,
                                anyhow::anyhow!(
                                    "release {release_id} externally transitioned to {}",
                                    cur.stage.as_str()
                                ),
                            ));
                            break;
                        }
                    }

                    let st_started_ms = now_ms();
                    let st_timer = Instant::now();
                    advance_release(
                        &self.store,
                        Some(&self.events),
                        ReleaseAdvance {
                            repo_name,
                            repo_cfg,
                            release_id: &release_id,
                            next: stage,
                            auto_reverted: false,
                            submission_ids: &submission_ids,
                        },
                    )?;
                    let cmd_res = self.run_plane2_stage_adapter(
                        repo_name,
                        repo_cfg,
                        stage,
                        &release_id,
                        &target_sha,
                        deployed_from_sha.as_deref(),
                        release_guard.path(),
                    );
                    let st_ended_ms = now_ms();
                    record_p2_span(
                        stage,
                        st_started_ms,
                        st_ended_ms,
                        st_timer.elapsed().as_millis() as u64,
                        &mut stage_summary,
                    );
                    if let Err(err) = cmd_res {
                        stage_failure = Some((stage, err));
                        break;
                    }

                    // Pre-cutover supersession check: did a newer wave.landed tip arrive?
                    if let Some(newer_tip) =
                        self.newer_landed_tip_available(repo_name, &target_sha)?
                    {
                        let sup_started_ms = now_ms();
                        advance_release(
                            &self.store,
                            Some(&self.events),
                            ReleaseAdvance {
                                repo_name,
                                repo_cfg,
                                release_id: &release_id,
                                next: Plane2State::Superseded,
                                auto_reverted: false,
                                submission_ids: &[],
                            },
                        )?;
                        let sup_ended_ms = now_ms();
                        record_p2_span(
                            Plane2State::Superseded,
                            sup_started_ms,
                            sup_ended_ms,
                            sup_ended_ms.saturating_sub(sup_started_ms),
                            &mut stage_summary,
                        );
                        let _ = self.store.update_release_summary(
                            &release_id,
                            &serde_json::to_string(&stage_summary)?,
                        );
                        releases_superseded.push(json!({
                            "repo": repo_name,
                            "release_id": release_id,
                            "superseded_target_sha": target_sha,
                            "newer_tip": newer_tip,
                            "at_stage": stage.as_str(),
                        }));
                        superseded_before_cutover = true;
                        break;
                    }
                }

                if superseded_before_cutover {
                    // Restart immediately on the newest landed main tip!
                    continue;
                }

                let outcome = match stage_failure {
                    Some((failed_stage, err)) => Err((failed_stage, err)),
                    None => {
                        // Enter CuttingOver (non-supersedeable point of commitment).
                        let cut_started_ms = now_ms();
                        let cut_timer = Instant::now();
                        advance_release(
                            &self.store,
                            Some(&self.events),
                            ReleaseAdvance {
                                repo_name,
                                repo_cfg,
                                release_id: &release_id,
                                next: Plane2State::CuttingOver,
                                auto_reverted: false,
                                submission_ids: &submission_ids,
                            },
                        )?;
                        let cut_res = self.run_plane2_stage_adapter(
                            repo_name,
                            repo_cfg,
                            Plane2State::CuttingOver,
                            &release_id,
                            &target_sha,
                            deployed_from_sha.as_deref(),
                            release_guard.path(),
                        );
                        let cut_ended_ms = now_ms();
                        record_p2_span(
                            Plane2State::CuttingOver,
                            cut_started_ms,
                            cut_ended_ms,
                            cut_timer.elapsed().as_millis() as u64,
                            &mut stage_summary,
                        );
                        match cut_res {
                            Ok(()) => {
                                let live_started_ms = now_ms();
                                let live_timer = Instant::now();
                                match advance_release(
                                    &self.store,
                                    Some(&self.events),
                                    ReleaseAdvance {
                                        repo_name,
                                        repo_cfg,
                                        release_id: &release_id,
                                        next: Plane2State::Live,
                                        auto_reverted: false,
                                        submission_ids: &submission_ids,
                                    },
                                ) {
                                    Ok(out) => {
                                        let live_ended_ms = now_ms();
                                        record_p2_span(
                                            Plane2State::Live,
                                            live_started_ms,
                                            live_ended_ms,
                                            live_timer.elapsed().as_millis() as u64,
                                            &mut stage_summary,
                                        );
                                        let _ = self.store.update_release_summary(
                                            &release_id,
                                            &serde_json::to_string(&stage_summary)?,
                                        );
                                        Ok(out)
                                    }
                                    Err(err) => Err((Plane2State::CuttingOver, err)),
                                }
                            }
                            Err(err) => Err((Plane2State::CuttingOver, err)),
                        }
                    }
                };

                match outcome {
                    Ok(out) => {
                        releases_live.push(json!({
                            "repo": repo_name,
                            "release_id": release_id,
                            "target_sha": target_sha,
                            "coalesced_diff_count": submission_ids.len(),
                            "cleared_breakers": out["cleared_breakers"],
                        }));
                    }
                    Err((failed_stage, err)) => {
                        let terminal_stage = if failed_stage == Plane2State::CuttingOver {
                            Plane2State::Reverted
                        } else {
                            Plane2State::Failed
                        };
                        let rev_started_ms = now_ms();
                        let rev_timer = Instant::now();
                        if let Ok(Some(cur)) = self.store.open_readonly()?.get_release(&release_id)
                        {
                            if !cur.stage.is_terminal() {
                                advance_release(
                                    &self.store,
                                    Some(&self.events),
                                    ReleaseAdvance {
                                        repo_name,
                                        repo_cfg,
                                        release_id: &release_id,
                                        next: terminal_stage,
                                        auto_reverted: terminal_stage == Plane2State::Reverted,
                                        submission_ids: &submission_ids,
                                    },
                                )?;
                            }
                        }
                        let rev_ended_ms = now_ms();
                        record_p2_span(
                            terminal_stage,
                            rev_started_ms,
                            rev_ended_ms,
                            rev_timer.elapsed().as_millis() as u64,
                            &mut stage_summary,
                        );
                        let _ = self.store.update_release_summary(
                            &release_id,
                            &serde_json::to_string(&stage_summary)?,
                        );

                        // Coalesced range binary search + clean auto-revert + scoped ReleaseBreaker.
                        let range_commits = deployed_from_sha
                            .as_deref()
                            .map(|from| self.first_parent_range(&repo_cfg.path, from, &target_sha))
                            .unwrap_or_default();

                        let mut culprit_sha = target_sha.clone();
                        let mut bisected = false;
                        let mut auto_revert_submission_id: Option<String> = None;
                        let mut auto_revert_failed = false;

                        if range_commits.len() > 1 {
                            bisected = true;
                            culprit_sha = self.bisect_release_culprit(
                                repo_name,
                                repo_cfg,
                                &release_id,
                                deployed_from_sha.as_deref(),
                                &range_commits,
                                failed_stage,
                            );
                            match self.submit_clean_auto_revert(
                                repo_name,
                                repo_cfg,
                                &release_id,
                                &target_sha,
                                &culprit_sha,
                            ) {
                                Ok(sub_id) => auto_revert_submission_id = Some(sub_id),
                                Err(_) => auto_revert_failed = true,
                            }
                        }

                        let failures = self
                            .store
                            .open_readonly()?
                            .consecutive_release_failures(repo_name)?;
                        let mut tripped_breaker_id = None;
                        if auto_revert_failed || failures >= RELEASE_BREAKER_THRESHOLD {
                            let culprit_parent =
                                vcs::rev(&repo_cfg.path, &format!("{culprit_sha}^1")).ok();
                            let mut footprint = culprit_parent
                                .as_deref()
                                .map(|p| diff_paths_between(&repo_cfg.path, p, &culprit_sha))
                                .filter(|v| !v.is_empty())
                                .or_else(|| {
                                    deployed_from_sha.as_deref().map(|from| {
                                        diff_paths_between(&repo_cfg.path, from, &target_sha)
                                    })
                                })
                                .unwrap_or_default();
                            if footprint.is_empty() {
                                footprint.push("*".to_owned());
                            }
                            let reason = if auto_revert_failed {
                                format!(
                                    "auto-revert failed for culprit {culprit_sha} (stage {}): {err:#}",
                                    failed_stage.as_str()
                                )
                            } else {
                                format!("consecutive release failures ({failures}): {err:#}")
                            };
                            let tripped = trip_breaker(
                                &self.store,
                                Some(&self.events),
                                repo_name,
                                &culprit_sha,
                                &footprint,
                                &reason,
                            )?;
                            let _ = self.emit_alert(
                                repo_name,
                                "release_breaker_tripped",
                                &tripped["breaker"],
                            );
                            tripped_breaker_id =
                                tripped["breaker"]["breaker_id"].as_str().map(str::to_owned);
                        }

                        releases_reverted.push(json!({
                            "repo": repo_name,
                            "release_id": release_id,
                            "target_sha": target_sha,
                            "failed_stage": failed_stage.as_str(),
                            "terminal_stage": terminal_stage.as_str(),
                            "culprit_sha": culprit_sha,
                            "bisected": bisected,
                            "auto_revert_submission_id": auto_revert_submission_id,
                            "consecutive_failures": failures,
                            "tripped_breaker_id": tripped_breaker_id,
                            "error": format!("{err:#}"),
                        }));
                    }
                }
                break;
            }
        }

        Ok(json!({
            "ok": true,
            "releases_live": releases_live,
            "releases_reverted": releases_reverted,
            "releases_superseded": releases_superseded,
            "held_by_breaker": held_by_breaker,
            "rejected_unauthorized": rejected_unauthorized,
        }))
    }

    fn newer_landed_tip_available(
        &self,
        repo_name: &str,
        current_target_sha: &str,
    ) -> Result<Option<String>> {
        let ro = self.store.open_readonly()?;
        let pending = ro.list_pending_release_submissions(repo_name)?;
        if let Some(newest) = pending.last() {
            let latest_sha = newest
                .terminal_sha
                .as_deref()
                .unwrap_or(newest.head_sha.as_str());
            if latest_sha != current_target_sha {
                return Ok(Some(latest_sha.to_owned()));
            }
        }
        if let Some(wave_head) = ro.latest_landed_wave_head(repo_name)? {
            if wave_head != current_target_sha {
                return Ok(Some(wave_head));
            }
        }
        Ok(None)
    }

    fn first_parent_range(&self, repo_path: &Path, from_sha: &str, to_sha: &str) -> Vec<String> {
        if from_sha == to_sha {
            return Vec::new();
        }
        let range = format!("{from_sha}..{to_sha}");
        let Ok(out) = vcs::git(
            repo_path,
            &["rev-list", "--reverse", "--first-parent", &range],
        ) else {
            return Vec::new();
        };
        out.lines()
            .map(str::trim)
            .filter(|s| lower_hex(s, 40))
            .map(str::to_owned)
            .collect()
    }

    fn bisect_release_culprit(
        &self,
        repo_name: &str,
        repo_cfg: &Repo,
        release_id: &str,
        deployed_from_sha: Option<&str>,
        commits: &[String],
        failed_stage: Plane2State,
    ) -> String {
        if commits.is_empty() {
            return String::new();
        }
        let mut lo = 0usize;
        let mut hi = commits.len() - 1;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let probe_sha = &commits[mid];
            let probe_ok = match EphemeralCheckoutGuard::create(
                repo_name,
                &repo_cfg.path,
                "bisect",
                &format!("{release_id}:{mid}"),
                probe_sha,
            ) {
                Ok(guard) => self
                    .run_plane2_stage_adapter(
                        repo_name,
                        repo_cfg,
                        failed_stage,
                        release_id,
                        probe_sha,
                        deployed_from_sha,
                        guard.path(),
                    )
                    .is_ok(),
                Err(_) => false,
            };
            if probe_ok {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        commits[lo].clone()
    }

    fn submit_clean_auto_revert(
        &self,
        repo_name: &str,
        repo_cfg: &Repo,
        release_id: &str,
        tip_sha: &str,
        culprit_sha: &str,
    ) -> Result<String> {
        let culprit_parent = vcs::rev(&repo_cfg.path, &format!("{culprit_sha}^1"))
            .context("cannot resolve culprit first parent for auto-revert")?;
        // Three-way merge with base=culprit, ours=tip, theirs=culprit^1 computes a clean revert tree!
        let outcome = merge_three_way(
            &repo_cfg.path,
            culprit_sha,
            tip_sha,
            &culprit_parent,
            repo_cfg.merge.as_ref(),
        )?;
        let revert_tree = outcome
            .tree
            .context("auto-revert conflicted cleanly; requires scoped ReleaseBreaker")?;
        let msg = format!(
            "local-ci: auto-revert {culprit_sha}\n\nReverts culprit commit from failed release {release_id}.\n\nActor-Kind: service\nAgent-Role: integrator\nIntegrator-Agent: local-ci\nIntegrator-Session: {}\nIntegrator-Model: {}\n",
            default_integrator_session(),
            default_integrator_model(),
        );
        let revert_sha = commit_tree(&repo_cfg.path, &revert_tree, &[tip_sha], &msg)?;
        let pin_ref = format!("refs/local-ci/pins/{revert_sha}");
        vcs::git(&repo_cfg.path, &["update-ref", &pin_ref, &revert_sha])?;
        let touched = diff_paths_between(&repo_cfg.path, tip_sha, &revert_sha);
        let submission_id = next_unique_id("sub", repo_name, &format!("revert:{culprit_sha}"));
        let intent_json = json!({
            "auto_revert_of": culprit_sha,
            "release_id": release_id,
            "repair_eligible": false,
        })
        .to_string();
        let (row, _, seq) = self.store.submit_conveyor(
            NewSubmission {
                submission_id: submission_id.clone(),
                repo: repo_name.to_owned(),
                repair_of_id: None,
                fixes_breaker_id: None,
                task_id: None,
                branch: format!("refs/heads/auto-revert/{}", &culprit_sha[..12]),
                worktree_path: None,
                base_sha: tip_sha.to_owned(),
                head_sha: revert_sha.clone(),
                pin_ref,
                deploy_state: Some("pending".to_owned()),
                intent_json,
            },
            &touched,
        )?;
        self.events.publish(seq);
        let ev_seq = self.store.emit_event(
            repo_name,
            "release.auto_revert_submitted",
            &json!({
                "repo": repo_name,
                "release_id": release_id,
                "culprit_sha": culprit_sha,
                "revert_sha": revert_sha,
                "submission_id": row.submission_id,
                "repair_eligible": false,
            }),
            false,
        )?;
        self.events.publish(ev_seq);
        Ok(row.submission_id)
    }

    #[allow(clippy::too_many_arguments)]
    fn run_plane2_stage_adapter(
        &self,
        repo_name: &str,
        repo_cfg: &Repo,
        stage: Plane2State,
        release_id: &str,
        target_sha: &str,
        deployed_from_sha: Option<&str>,
        work_dir: &Path,
    ) -> Result<()> {
        let Some(publish) = &repo_cfg.publish else {
            return Ok(());
        };
        let from_str = deployed_from_sha.unwrap_or("");
        let sealed_dir = work_dir.to_string_lossy();
        let stage_str = stage.as_str();

        let (hook_label, argv) = build_plane2_stage_argv(
            publish,
            stage,
            &sealed_dir,
            target_sha,
            from_str,
            release_id,
        );
        if argv.is_empty() {
            return Ok(());
        }

        let mut owned_env: Vec<(String, String)> = vec![
            ("LOCAL_CI_REPO".to_owned(), repo_name.to_owned()),
            ("LOCAL_CI_RELEASE_ID".to_owned(), release_id.to_owned()),
            ("LOCAL_CI_TARGET_SHA".to_owned(), target_sha.to_owned()),
            ("LOCAL_CI_SHA".to_owned(), target_sha.to_owned()),
            ("LOCAL_CI_FROM_SHA".to_owned(), from_str.to_owned()),
            ("LOCAL_CI_STAGE".to_owned(), stage_str.to_owned()),
            ("LOCAL_CI_PLANE".to_owned(), "2".to_owned()),
            (
                "LOCAL_CI_RELEASE_SLICE".to_owned(),
                RELEASE_SLICE.to_owned(),
            ),
        ];
        if let Some(env_file) = &publish.env_file {
            if let Ok(extra) = crate::deploy::load_env_file(env_file) {
                for (k, v) in extra {
                    owned_env.push((k, v));
                }
            }
        }
        let env_refs: Vec<(&str, String)> = owned_env
            .iter()
            .map(|(k, v)| (k.as_str(), v.clone()))
            .collect();
        run_plane2_in_release_slice(hook_label, &argv, work_dir, &env_refs)
    }

    /// Event-driven Plane 1 daemon loop: processes queued submissions on startup, then blocks
    /// on `EventBus` with zero busy-looping until new events arrive or the engine shuts down.
    pub fn run_conveyor_loop(self: Arc<Self>) {
        let mut cursor = 0u64;
        while !self.events.is_closed() {
            let before = self.events.current_seq();
            if let Err(e) = self.process_pending_submissions() {
                eprintln!("CI Plane 1 conveyor warning. {e:#}");
            }
            cursor = cursor.max(before);
            let observed = self.events.wait_for_seq(cursor, None);
            if self.events.is_closed() {
                break;
            }
            cursor = observed;
        }
    }

    /// Event-driven Plane 2 daemon loop: coalesces pending landed waves on startup, then blocks
    /// on `EventBus` with zero busy-looping until `wave.landed` / `queue.resumed` arrives.
    pub fn run_release_loop(self: Arc<Self>) {
        let mut cursor = 0u64;
        while !self.events.is_closed() {
            let before = self.events.current_seq();
            if let Err(e) = self.process_pending_releases() {
                eprintln!("CI Plane 2 release warning. {e:#}");
            }
            cursor = cursor.max(before);
            let observed = self.events.wait_for_seq(cursor, None);
            if self.events.is_closed() {
                break;
            }
            cursor = observed;
        }
    }
}

fn substitute_publish_placeholders(
    template: &[String],
    sealed_dir: &str,
    target_sha: &str,
    from_sha: &str,
    release_id: &str,
    stage: &str,
) -> Vec<String> {
    template
        .iter()
        .map(|arg| {
            arg.replace("{sealed_dir}", sealed_dir)
                .replace("{sha}", target_sha)
                .replace("{target_sha}", target_sha)
                .replace("{from_sha}", from_sha)
                .replace("{release_id}", release_id)
                .replace("{stage}", stage)
        })
        .collect()
}

fn build_plane2_stage_argv(
    publish: &PublishConfig,
    stage: Plane2State,
    sealed_dir: &str,
    target_sha: &str,
    from_sha: &str,
    release_id: &str,
) -> (&'static str, Vec<String>) {
    let stage_str = stage.as_str();
    let per_stage = match stage {
        Plane2State::Building => ("publish.build_cmd", &publish.build_cmd),
        Plane2State::Rehearsing => ("publish.rehearse_cmd", &publish.rehearse_cmd),
        Plane2State::Diffing => ("publish.diff_cmd", &publish.diff_cmd),
        Plane2State::CuttingOver => ("publish.production_cmd", &publish.production_cmd),
        _ => ("publish.noop", &publish.build_cmd),
    };
    if !per_stage.1.is_empty() {
        return (
            per_stage.0,
            substitute_publish_placeholders(
                per_stage.1,
                sealed_dir,
                target_sha,
                from_sha,
                release_id,
                stage_str,
            ),
        );
    }
    if !publish.release_cmd.is_empty() {
        let mut argv = substitute_publish_placeholders(
            &publish.release_cmd,
            sealed_dir,
            target_sha,
            from_sha,
            release_id,
            stage_str,
        );
        argv.extend([
            "--stage".to_owned(),
            stage_str.to_owned(),
            "--target".to_owned(),
            target_sha.to_owned(),
            "--from".to_owned(),
            from_sha.to_owned(),
            "--release-id".to_owned(),
            release_id.to_owned(),
        ]);
        return ("publish.release_cmd", argv);
    }
    ("publish.noop", Vec::new())
}
