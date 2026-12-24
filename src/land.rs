use crate::config::{now_ms, run_declarative_hook, Registry, Repo, MAIN};
use crate::receipt::lower_hex;
use crate::store::{
    make_id, EventBus, NewSubmission, Plane1State, Plane2State, Store, StoreReadOnly,
};
use crate::vcs;
use anyhow::{ensure, Context, Result};
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

#[derive(Args)]
pub struct Land {
    #[command(subcommand)]
    pub action: LandAction,
}

#[derive(Subcommand)]
pub enum LandAction {
    /// Submit a branch/worktree revision to the Plane 1 conveyor belt
    Submit(LandSubmitArgs),
    /// Cancel a queued or active submission without reaping its worktree or commits
    Cancel(LandCancelArgs),
    /// Read-only conveyor-belt and Plane 2 status (zero DB/event writes)
    Status(LandStatusArgs),
    /// Pause conveyor-belt progression for a repository
    Pause(LandPauseArgs),
    /// Resume conveyor-belt progression for a repository
    Resume(LandResumeArgs),
    /// Manage ReleaseBreaker fences
    Breaker(BreakerCmd),
    /// Lawfully prune 30-day ephemeral ring tables (spans, exited transitions, acked outbox)
    PruneRing,
}

#[derive(Args, Clone, Debug, Serialize, Deserialize)]
pub struct LandSubmitArgs {
    #[arg(long, default_value = ".")]
    pub repo: String,
    #[arg(long)]
    pub task: Option<String>,
    #[arg(long)]
    pub fixes_breaker: Option<String>,
    #[arg(long)]
    pub repair_of: Option<String>,
    #[arg(long, default_value = "{}")]
    pub intent_json: String,
}

#[derive(Args, Clone, Debug, Serialize, Deserialize)]
pub struct LandCancelArgs {
    pub id: String,
    #[arg(long, default_value = "cancelled by operator")]
    pub reason: String,
}

#[derive(Args, Clone, Debug, Serialize, Deserialize)]
pub struct LandStatusArgs {
    #[arg(long)]
    pub repo: Option<String>,
}

#[derive(Args, Clone, Debug, Serialize, Deserialize)]
pub struct LandPauseArgs {
    #[arg(long, default_value = ".")]
    pub repo: String,
    #[arg(long)]
    pub reason: Option<String>,
}

#[derive(Args, Clone, Debug, Serialize, Deserialize)]
pub struct LandResumeArgs {
    #[arg(long, default_value = ".")]
    pub repo: String,
}

#[derive(Args)]
pub struct BreakerCmd {
    #[command(subcommand)]
    pub action: BreakerAction,
}

#[derive(Subcommand)]
pub enum BreakerAction {
    /// Trip a ReleaseBreaker fencing a culprit footprint
    Trip(BreakerTripArgs),
    /// List release breakers (read-only)
    List(BreakerListArgs),
}

#[derive(Args, Clone, Debug, Serialize, Deserialize)]
pub struct BreakerTripArgs {
    #[arg(long, default_value = ".")]
    pub repo: String,
    #[arg(long)]
    pub culprit_sha: String,
    #[arg(long = "footprint", required = true)]
    pub footprint: Vec<String>,
    #[arg(long, default_value = "release regression detected")]
    pub reason: String,
}

#[derive(Args, Clone, Debug, Serialize, Deserialize)]
pub struct BreakerListArgs {
    #[arg(long)]
    pub repo: Option<String>,
    #[arg(long)]
    pub all: bool,
}

fn resolve_worktree_path(raw: &str, name: &str, repo: &Repo) -> Result<PathBuf> {
    if raw == name {
        repo.path
            .canonicalize()
            .with_context(|| format!("canonicalizing {}", repo.path.display()))
    } else {
        Path::new(raw)
            .canonicalize()
            .with_context(|| format!("canonicalizing {raw}"))
    }
}

fn diff_touched_paths(worktree: &Path, base_sha: &str, head_sha: &str) -> Result<Vec<String>> {
    if base_sha == head_sha {
        return Ok(Vec::new());
    }
    let bytes = vcs::git_bytes(
        worktree,
        &[
            "diff",
            "--no-renames",
            "--name-only",
            "-z",
            base_sha,
            head_sha,
        ],
    )?;
    let mut paths = Vec::new();
    for entry in bytes.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        paths.push(
            std::str::from_utf8(entry)
                .context("non-UTF8 path in git diff")?
                .to_owned(),
        );
    }
    Ok(paths)
}

pub fn submit(
    store: &Store,
    bus: Option<&EventBus>,
    registry: &Registry,
    args: &LandSubmitArgs,
) -> Result<Value> {
    let (repo_name, repo_cfg) = registry.resolve(&args.repo)?;
    let worktree = resolve_worktree_path(&args.repo, repo_name, repo_cfg)?;
    let intent_val: Value =
        serde_json::from_str(&args.intent_json).context("--intent-json must be valid JSON")?;
    ensure!(
        intent_val.is_object(),
        "--intent-json must be a JSON object"
    );

    let head_sha = vcs::rev(&worktree, "HEAD")?;
    let branch = vcs::head_ref(&worktree).unwrap_or_else(|_| "HEAD".to_owned());
    let base_sha = vcs::git(&worktree, &["merge-base", MAIN, &head_sha])
        .or_else(|_| vcs::rev(&worktree, MAIN))
        .unwrap_or_else(|_| head_sha.clone());
    let touched = diff_touched_paths(&worktree, &base_sha, &head_sha)?;

    let pin_ref = format!("refs/local-ci/pins/{head_sha}");
    vcs::git(&worktree, &["update-ref", &pin_ref, &head_sha])
        .with_context(|| format!("pinning {pin_ref}"))?;

    let ts = now_ms();
    let seed = format!(
        "{repo_name}:{branch}:{head_sha}:{}:{ts}",
        args.task.as_deref().unwrap_or("")
    );
    let submission_id = make_id("sub", seed.as_bytes());
    let is_plane2 = repo_cfg.artifacts.is_some() || repo_cfg.publish.is_some();
    let deploy_state = if is_plane2 {
        Some("pending".to_owned())
    } else {
        Some("not_applicable".to_owned())
    };

    let (row, superseded_id, seq) = store.submit_conveyor(
        NewSubmission {
            submission_id,
            repo: repo_name.to_owned(),
            repair_of_id: args.repair_of.clone(),
            fixes_breaker_id: args.fixes_breaker.clone(),
            task_id: args.task.clone(),
            branch,
            worktree_path: Some(worktree.to_string_lossy().into_owned()),
            base_sha,
            head_sha,
            pin_ref: pin_ref.clone(),
            deploy_state,
            intent_json: serde_json::to_string(&intent_val)?,
        },
        &touched,
    )?;
    if let Some(bus) = bus {
        bus.publish(seq);
    }

    let paused = store
        .open_readonly()?
        .repo_controls(Some(repo_name))?
        .first()
        .is_some_and(|c| c.paused);

    Ok(json!({
        "ok": true,
        "submission": row,
        "superseded_id": superseded_id,
        "pin_ref": pin_ref,
        "touched_paths": touched,
        "paused": paused,
        "event_seq": seq,
    }))
}

pub fn cancel(store: &Store, bus: Option<&EventBus>, args: &LandCancelArgs) -> Result<Value> {
    let (row, seq) =
        store.transition_submission(&args.id, Plane1State::Cancelled, &args.reason, None, None)?;
    if let Some(bus) = bus {
        bus.publish(seq);
    }
    Ok(json!({
        "ok": true,
        "submission_id": row.submission_id,
        "state": row.state,
        "reason": row.reason,
        "worktree_preserved": true,
        "commits_preserved": true,
        "event_seq": seq,
    }))
}

/// Strictly read-only status query (ADR-07 zero-amplification invariant):
/// accepts `&StoreReadOnly`, never writes rows or events, and surfaces
/// blocked, escalated, quarantined, and active breaker items at top level.
pub fn status_ro(ro: Option<&StoreReadOnly>, repo: Option<&str>) -> Result<Value> {
    let Some(ro) = ro else {
        return Ok(json!({
            "ok": true,
            "repo": repo,
            "paused": false,
            "pause_reason": null,
            "blocked": [],
            "escalated": [],
            "quarantined": [],
            "breakers": [],
            "active": [],
            "recent": [],
            "releases": [],
        }));
    };

    let submissions = ro.list_submissions(repo)?;
    let breakers = ro.list_breakers(repo, true)?;
    let controls = ro.repo_controls(repo)?;
    let releases = ro.list_releases(repo)?;

    let paused_controls: Vec<_> = controls.iter().filter(|c| c.paused).collect();
    let paused = !paused_controls.is_empty();
    let pause_reason = paused_controls.first().and_then(|c| c.pause_reason.clone());

    let mut active = Vec::new();
    let mut escalated = Vec::new();
    let mut quarantined = Vec::new();
    let mut recent = Vec::new();

    for sub in submissions {
        match sub.state {
            Plane1State::Escalated => escalated.push(sub),
            Plane1State::Quarantined => quarantined.push(sub),
            s if s.is_active() => active.push(sub),
            _ => recent.push(sub),
        }
    }

    let mut blocked = Vec::new();
    for c in &paused_controls {
        blocked.push(json!({
            "kind": "paused",
            "repo": c.repo,
            "reason": c.pause_reason,
        }));
    }
    for b in &breakers {
        blocked.push(json!({
            "kind": "release_breaker",
            "breaker_id": b.breaker_id,
            "repo": b.repo,
            "culprit_sha": b.culprit_sha,
            "fenced_footprint": b.fenced_footprint,
            "reason": b.reason,
        }));
    }
    for s in &quarantined {
        blocked.push(json!({
            "kind": "quarantined",
            "submission_id": s.submission_id,
            "repo": s.repo,
            "branch": s.branch,
            "reason": s.reason,
        }));
    }
    for s in &escalated {
        blocked.push(json!({
            "kind": "escalated",
            "submission_id": s.submission_id,
            "repo": s.repo,
            "branch": s.branch,
            "reason": s.reason,
        }));
    }

    Ok(json!({
        "ok": true,
        "repo": repo,
        "paused": paused,
        "pause_reason": pause_reason,
        "blocked": blocked,
        "escalated": escalated,
        "quarantined": quarantined,
        "breakers": breakers,
        "active": active,
        "recent": recent,
        "releases": releases,
    }))
}

pub fn pause(
    store: &Store,
    bus: Option<&EventBus>,
    repo: &str,
    reason: Option<&str>,
) -> Result<Value> {
    let (ctrl, seq) = store.set_repo_paused(repo, true, reason)?;
    if let Some(bus) = bus {
        bus.publish(seq);
    }
    Ok(json!({
        "ok": true,
        "control": ctrl,
        "event_seq": seq,
    }))
}

pub fn resume(store: &Store, bus: Option<&EventBus>, repo: &str) -> Result<Value> {
    let (ctrl, seq) = store.set_repo_paused(repo, false, None)?;
    if let Some(bus) = bus {
        bus.publish(seq);
    }
    Ok(json!({
        "ok": true,
        "control": ctrl,
        "event_seq": seq,
    }))
}

pub fn trip_breaker(
    store: &Store,
    bus: Option<&EventBus>,
    repo: &str,
    culprit_sha: &str,
    footprint: &[String],
    reason: &str,
) -> Result<Value> {
    ensure!(
        lower_hex(culprit_sha, 40),
        "culprit_sha must be a lowercase 40-char SHA-1"
    );
    let ts = now_ms();
    let seed = format!("{repo}:{culprit_sha}:{}:{ts}", footprint.join(","));
    let breaker_id = make_id("brk", seed.as_bytes());
    let (row, seq) = store.trip_breaker(&breaker_id, repo, culprit_sha, footprint, reason)?;
    if let Some(bus) = bus {
        bus.publish(seq);
    }
    Ok(json!({
        "ok": true,
        "breaker": row,
        "event_seq": seq,
    }))
}

pub fn list_breakers_ro(
    ro: Option<&StoreReadOnly>,
    repo: Option<&str>,
    active_only: bool,
) -> Result<Value> {
    let breakers = match ro {
        Some(ro) => ro.list_breakers(repo, active_only)?,
        None => Vec::new(),
    };
    Ok(json!({
        "ok": true,
        "repo": repo,
        "active_only": active_only,
        "breakers": breakers,
    }))
}

pub fn mark_landed(
    store: &Store,
    bus: Option<&EventBus>,
    repo_name: &str,
    repo_cfg: &Repo,
    submission_id: &str,
    terminal_sha: &str,
) -> Result<Value> {
    let (row, seq) = store.transition_submission(
        submission_id,
        Plane1State::Landed,
        "landed on main",
        Some(terminal_sha),
        None,
    )?;
    if let Some(bus) = bus {
        bus.publish(seq);
    }
    if !repo_cfg.on_landed.is_empty() {
        run_declarative_hook(
            "on_landed",
            &repo_cfg.on_landed,
            &repo_cfg.path,
            &[
                ("LOCAL_CI_REPO", repo_name.to_owned()),
                ("LOCAL_CI_SUBMISSION_ID", submission_id.to_owned()),
                ("LOCAL_CI_TERMINAL_SHA", terminal_sha.to_owned()),
            ],
        )?;
    }
    Ok(json!({
        "ok": true,
        "submission": row,
        "event_seq": seq,
    }))
}

pub struct ReleaseAdvance<'a> {
    pub repo_name: &'a str,
    pub repo_cfg: &'a Repo,
    pub release_id: &'a str,
    pub next: Plane2State,
    pub auto_reverted: bool,
    pub submission_ids: &'a [String],
}

pub fn advance_release(
    store: &Store,
    bus: Option<&EventBus>,
    req: ReleaseAdvance<'_>,
) -> Result<Value> {
    let (row, cleared_breakers, seq) = store.transition_release(
        req.release_id,
        req.next,
        req.auto_reverted,
        req.submission_ids,
    )?;
    if let Some(bus) = bus {
        bus.publish(seq);
    }
    if req.next == Plane2State::Live && !req.repo_cfg.on_deployed.is_empty() {
        run_declarative_hook(
            "on_deployed",
            &req.repo_cfg.on_deployed,
            &req.repo_cfg.path,
            &[
                ("LOCAL_CI_REPO", req.repo_name.to_owned()),
                ("LOCAL_CI_RELEASE_ID", req.release_id.to_owned()),
                ("LOCAL_CI_TARGET_SHA", row.target_sha.clone()),
            ],
        )?;
    }
    Ok(json!({
        "ok": true,
        "release": row,
        "cleared_breakers": cleared_breakers,
        "event_seq": seq,
    }))
}
