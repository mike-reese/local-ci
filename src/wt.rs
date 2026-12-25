use crate::config::{now_ms, run_declarative_hook, slug, Registry, Repo};
use crate::store::{
    make_id, EventBus, LeaseState, NewLease, Plane1State, Store, StoreReadOnly, SubmissionRow,
};
use crate::vcs;
use anyhow::{bail, ensure, Context, Result};
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

pub const DEFAULT_BUILD_TARGETS_ROOT: &str = "/home/mike/Work/Code/build-targets";

#[derive(Args)]
pub struct Wt {
    #[command(subcommand)]
    pub action: WtAction,
}

#[derive(Subcommand)]
pub enum WtAction {
    /// Create a linked worktree paired with an isolated NVMe target dir and lease
    New(WtNewArgs),
    /// List tracked worktree leases (read-only)
    List(WtListArgs),
    /// Explicitly remove a worktree and its paired target dir
    Rm(WtRmArgs),
    /// Safely reap terminal-lineage worktrees with clean status, zero live holders, and live deploy
    Gc(WtGcArgs),
}

#[derive(Args)]
pub struct WtNewArgs {
    pub slug: String,
    #[arg(long, default_value = ".")]
    pub repo: String,
    #[arg(long)]
    pub task: Option<String>,
    #[arg(long)]
    pub base: Option<String>,
}

#[derive(Args)]
pub struct WtListArgs {
    #[arg(long)]
    pub repo: Option<String>,
}

#[derive(Args)]
pub struct WtRmArgs {
    pub slug: String,
    #[arg(long, default_value = ".")]
    pub repo: String,
    #[arg(long)]
    pub force: bool,
}

#[derive(Args)]
pub struct WtGcArgs {
    #[arg(long)]
    pub repo: Option<String>,
    #[arg(long)]
    pub dry_run: bool,
}

fn build_targets_root() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("LOCAL_CI_BUILD_TARGETS_DIR").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(dir);
        ensure!(
            p.is_absolute(),
            "LOCAL_CI_BUILD_TARGETS_DIR must be an absolute path"
        );
        return Ok(p);
    }
    Ok(PathBuf::from(DEFAULT_BUILD_TARGETS_ROOT))
}

pub fn worktree_parent_for(repo_path: &Path) -> Result<PathBuf> {
    let canon = repo_path
        .canonicalize()
        .with_context(|| format!("canonicalizing {}", repo_path.display()))?;
    let name = canon
        .file_name()
        .and_then(|s| s.to_str())
        .context("repository directory name")?;
    let parent = canon.parent().context("repository parent directory")?;
    Ok(parent.join(format!("{name}-wt")))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EphemeralOwner {
    pub pid: u32,
    pub boot_id: String,
    pub kind: String,
    pub repo: String,
    pub created_ms: u64,
}

pub fn current_boot_id() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_owned())
        .unwrap_or_else(|_| "unknown".to_owned())
}

pub fn is_owner_alive(pid: u32, boot_id: &str) -> bool {
    if pid == 0 || boot_id != current_boot_id() {
        return false;
    }
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        return true;
    }
    let err = std::io::Error::last_os_error();
    matches!(err.raw_os_error(), Some(libc::EPERM))
}

pub fn ephemeral_owner_file(ephemeral_root: &Path, entry_name: &str) -> PathBuf {
    ephemeral_root.join(format!(".owner-{entry_name}.json"))
}

/// Unconditionally sweeps stale `.ephemeral/*` directories whose `(pid, boot_id)` owner
/// is dead (or missing/corrupt), checking both `<repo>-wt/.ephemeral` and `<repo>/.ephemeral`.
pub fn sweep_stale_ephemerals(
    registry: &Registry,
    repo_filter: Option<&str>,
    dry_run: bool,
) -> Result<Vec<Value>> {
    let mut swept = Vec::new();
    for (repo_name, repo_cfg) in &registry.repos {
        if let Some(filter) = repo_filter {
            if filter != repo_name {
                continue;
            }
        }
        let mut roots = vec![repo_cfg.path.join(".ephemeral")];
        if let Ok(wt_parent) = worktree_parent_for(&repo_cfg.path) {
            roots.push(wt_parent.join(".ephemeral"));
        }
        for eph_root in roots {
            if !eph_root.is_dir() {
                continue;
            }
            let Ok(entries) = fs::read_dir(&eph_root) else {
                continue;
            };
            let mut pruned_any = false;
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name_str) = name.to_str() else {
                    continue;
                };
                if name_str.starts_with(".owner-") {
                    continue;
                }
                let path = entry.path();
                if !path.is_dir() {
                    continue;
                }
                let owner_path = ephemeral_owner_file(&eph_root, name_str);
                let inner_owner = path.join(".local-ci-owner.json");
                let owner: Option<EphemeralOwner> = fs::read(&owner_path)
                    .or_else(|_| fs::read(&inner_owner))
                    .ok()
                    .and_then(|bytes| serde_json::from_slice(&bytes).ok());

                let alive = owner
                    .as_ref()
                    .is_some_and(|o| is_owner_alive(o.pid, &o.boot_id));
                if alive {
                    continue;
                }
                if !dry_run {
                    let path_str = path.to_string_lossy().into_owned();
                    let _ = vcs::git(
                        &repo_cfg.path,
                        &["worktree", "remove", "--force", &path_str],
                    );
                    let _ = fs::remove_dir_all(&path);
                    let _ = fs::remove_file(&owner_path);
                    pruned_any = true;
                }
                swept.push(json!({
                    "repo": repo_name,
                    "path": path,
                    "entry": name_str,
                    "owner_pid": owner.as_ref().map(|o| o.pid),
                    "owner_boot_id": owner.as_ref().map(|o| o.boot_id.as_str()),
                    "dry_run": dry_run,
                }));
            }
            if pruned_any {
                let _ = vcs::git(&repo_cfg.path, &["worktree", "prune"]);
            }
        }
    }
    Ok(swept)
}

/// Scans `/proc/[0-9]*/cwd` for any live process whose current working directory
/// is equal to or nested inside `worktree_path`.
pub fn find_cwd_holders(worktree_path: &Path) -> Vec<u32> {
    let target = match worktree_path.canonicalize() {
        Ok(p) => p,
        Err(_) => return Vec::new(),
    };
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut holders = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };
        let cwd_link = entry.path().join("cwd");
        if let Ok(cwd) = fs::read_link(cwd_link) {
            if cwd == target || cwd.starts_with(&target) {
                holders.push(pid);
            }
        }
    }
    holders.sort_unstable();
    holders
}

/// Scans `/proc/[0-9]*/fd/*` for any live process holding an open file descriptor
/// targeting `worktree_path` or a file/directory inside it.
pub fn find_fd_holders(worktree_path: &Path) -> Vec<u32> {
    let target = match worktree_path.canonicalize() {
        Ok(p) => p,
        Err(_) => return Vec::new(),
    };
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut holders = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };
        let fd_dir = entry.path().join("fd");
        let Ok(fds) = fs::read_dir(&fd_dir) else {
            continue;
        };
        for fd_entry in fds.flatten() {
            if let Ok(link) = fs::read_link(fd_entry.path()) {
                if link == target || link.starts_with(&target) {
                    holders.push(pid);
                    break;
                }
            }
        }
    }
    holders.sort_unstable();
    holders
}

pub fn find_process_holders(worktree_path: &Path) -> (Vec<u32>, Vec<u32>, Vec<u32>) {
    let cwd_pids = find_cwd_holders(worktree_path);
    let fd_pids = find_fd_holders(worktree_path);
    let mut all: Vec<u32> = cwd_pids.iter().chain(&fd_pids).copied().collect();
    all.sort_unstable();
    all.dedup();
    (cwd_pids, fd_pids, all)
}

fn is_worktree_clean(worktree_path: &Path) -> Result<bool> {
    let out = vcs::git(worktree_path, &["status", "--porcelain", "--ignored=no"])?;
    Ok(out.trim().is_empty())
}

pub fn create(
    store: &Store,
    bus: Option<&EventBus>,
    registry: &Registry,
    args: &WtNewArgs,
) -> Result<Value> {
    slug(&args.slug)?;
    let (repo_name, repo_cfg) = registry.resolve(&args.repo)?;
    let wt_parent = worktree_parent_for(&repo_cfg.path)?;
    fs::create_dir_all(&wt_parent)?;
    let wt_path = wt_parent.join(&args.slug);
    ensure!(
        !wt_path.try_exists()?,
        "worktree path {} already exists",
        wt_path.display()
    );

    let ts = now_ms();
    let seed = format!("{repo_name}:{}:{ts}", args.slug);
    let lease_id = make_id("lease", seed.as_bytes());
    let target_dir = build_targets_root()?.join(repo_name).join(&lease_id);
    fs::create_dir_all(&target_dir)?;

    let branch = match &args.task {
        Some(task_id) => format!("{task_id}-{}", args.slug),
        None => format!("wt/{}", args.slug),
    };
    let base_ref = args.base.as_deref().unwrap_or("HEAD");
    let wt_str = wt_path.to_string_lossy().into_owned();
    let add_res = vcs::git(
        &repo_cfg.path,
        &["worktree", "add", "-b", &branch, &wt_str, base_ref],
    );
    if let Err(err) = add_res {
        let _ = fs::remove_dir_all(&target_dir);
        return Err(err).context("creating git worktree");
    }

    if !repo_cfg.on_worktree_create.is_empty() {
        let mut env = vec![
            ("LOCAL_CI_REPO", repo_name.to_owned()),
            (
                "LOCAL_CI_REPO_PATH",
                repo_cfg.path.to_string_lossy().into_owned(),
            ),
            ("LOCAL_CI_WORKTREE", wt_str.clone()),
            ("LOCAL_CI_LEASE_ID", lease_id.clone()),
            (
                "LOCAL_CI_TARGET_DIR",
                target_dir.to_string_lossy().into_owned(),
            ),
            (
                "CARGO_TARGET_DIR",
                target_dir.to_string_lossy().into_owned(),
            ),
            ("LOCAL_CI_SLUG", args.slug.clone()),
        ];
        if let Some(task_id) = &args.task {
            env.push(("LOCAL_CI_TASK_ID", task_id.clone()));
        }
        if let Err(err) = run_declarative_hook(
            "on_worktree_create",
            &repo_cfg.on_worktree_create,
            &wt_path,
            &env,
        ) {
            let _ = vcs::git(&repo_cfg.path, &["worktree", "remove", "--force", &wt_str]);
            let _ = vcs::git(&repo_cfg.path, &["branch", "-D", &branch]);
            let _ = fs::remove_dir_all(&target_dir);
            return Err(err);
        }
    }

    let (lease, seq) = match store.create_lease(NewLease {
        lease_id,
        repo: repo_name.to_owned(),
        slug: args.slug.clone(),
        worktree_path: wt_str.clone(),
        target_dir: target_dir.to_string_lossy().into_owned(),
        task_id: args.task.clone(),
    }) {
        Ok(res) => res,
        Err(err) => {
            let _ = vcs::git(&repo_cfg.path, &["worktree", "remove", "--force", &wt_str]);
            let _ = vcs::git(&repo_cfg.path, &["branch", "-D", &branch]);
            let _ = fs::remove_dir_all(&target_dir);
            return Err(err);
        }
    };
    if let Some(bus) = bus {
        bus.publish(seq);
    }

    Ok(json!({
        "ok": true,
        "lease": lease,
        "branch": branch,
        "event_seq": seq,
    }))
}

pub fn list_ro(ro: Option<&StoreReadOnly>, repo: Option<&str>) -> Result<Value> {
    let leases = match ro {
        Some(ro) => ro.list_leases(repo)?,
        None => Vec::new(),
    };
    let items: Vec<Value> = leases
        .into_iter()
        .map(|l| {
            let wt_exists = Path::new(&l.worktree_path).exists();
            let target_exists = Path::new(&l.target_dir).exists();
            json!({
                "lease": l,
                "worktree_exists": wt_exists,
                "target_exists": target_exists,
            })
        })
        .collect();
    Ok(json!({
        "ok": true,
        "repo": repo,
        "leases": items,
    }))
}

pub fn remove(
    store: &Store,
    bus: Option<&EventBus>,
    registry: &Registry,
    args: &WtRmArgs,
) -> Result<Value> {
    let (repo_name, repo_cfg) = registry.resolve(&args.repo)?;
    let ro = store.open_readonly()?;
    let leases = ro.list_leases(Some(repo_name))?;
    let lease = leases
        .into_iter()
        .find(|l| l.slug == args.slug && l.state != LeaseState::Reaped)
        .with_context(|| {
            format!(
                "no active lease for slug '{}' in repo '{repo_name}'",
                args.slug
            )
        })?;

    let wt_path = Path::new(&lease.worktree_path);
    if !args.force && wt_path.exists() {
        let (_, _, holders) = find_process_holders(wt_path);
        ensure!(
            holders.is_empty(),
            "refusing to remove worktree {} with live cwd/fd holders: {:?}",
            wt_path.display(),
            holders
        );
        ensure!(
            is_worktree_clean(wt_path)?,
            "refusing to remove dirty worktree {}; pass --force to override",
            wt_path.display()
        );
    }

    let (_, seq1) = store.transition_lease(&lease.lease_id, LeaseState::Reclaiming)?;
    if let Some(bus) = bus {
        bus.publish(seq1);
    }

    if wt_path.exists() {
        let mut git_args = vec!["worktree", "remove"];
        if args.force {
            git_args.push("--force");
        }
        git_args.push(&lease.worktree_path);
        if let Err(err) = vcs::git(&repo_cfg.path, &git_args) {
            let _ = store.transition_lease(&lease.lease_id, LeaseState::Active);
            return Err(err).context("removing git worktree");
        }
    }
    let target_dir = Path::new(&lease.target_dir);
    if target_dir.exists() {
        fs::remove_dir_all(target_dir)?;
    }

    let (updated, seq2) = store.transition_lease(&lease.lease_id, LeaseState::Reaped)?;
    if let Some(bus) = bus {
        bus.publish(seq2);
    }
    Ok(json!({
        "ok": true,
        "lease": updated,
        "event_seq": seq2,
    }))
}

fn requires_plane2_live(repo_cfg: &Repo, deploy_state: Option<&str>) -> bool {
    if repo_cfg.artifacts.is_some() || repo_cfg.publish.is_some() {
        return true;
    }
    matches!(deploy_state, Some(s) if s != "not_applicable")
}

/// Traverses `supersedes_id` and `repair_of_id` chains starting from `root_sub` to find
/// whether any descendant reached terminal `Landed` (and `live` for Plane 2 repos).
fn resolve_terminal_descendant(
    ro: &StoreReadOnly,
    root_sub: &SubmissionRow,
    repo_cfg: &Repo,
) -> Result<Option<SubmissionRow>> {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    visited.insert(root_sub.submission_id.clone());
    queue.push_back(root_sub.clone());

    let mut landed_candidate: Option<SubmissionRow> = None;
    while let Some(curr) = queue.pop_front() {
        if curr.state == Plane1State::Landed {
            let deploy_state = curr.deploy_state.as_deref();
            if !requires_plane2_live(repo_cfg, deploy_state) || deploy_state == Some("live") {
                return Ok(Some(curr));
            }
            landed_candidate = Some(curr.clone());
        }
        for child in ro.find_descendant_submissions(&curr.submission_id)? {
            if visited.insert(child.submission_id.clone()) {
                queue.push_back(child);
            }
        }
    }
    Ok(landed_candidate)
}

pub fn gc(
    store: &Store,
    bus: Option<&EventBus>,
    registry: &Registry,
    args: &WtGcArgs,
) -> Result<Value> {
    let filter_repo = match &args.repo {
        Some(raw) => Some(registry.resolve(raw)?.0.to_owned()),
        None => None,
    };
    let swept_ephemerals = sweep_stale_ephemerals(registry, filter_repo.as_deref(), args.dry_run)?;
    let ro = store.open_readonly()?;
    let leases = ro.list_leases(filter_repo.as_deref())?;

    let mut reaped = Vec::new();
    let mut retained = Vec::new();

    for lease in leases {
        if lease.state == LeaseState::Reaped {
            continue;
        }
        let Ok(repo_cfg) = registry.repo(&lease.repo) else {
            retained.push(json!({
                "lease_id": lease.lease_id,
                "slug": lease.slug,
                "reason": "unregistered_repo",
            }));
            continue;
        };

        // 1. Cancelled leases are NEVER auto-reaped.
        let linked_sub = match &lease.diff_id {
            Some(diff_id) => ro.get_submission(diff_id)?,
            None => None,
        };
        if lease.cancelled
            || linked_sub
                .as_ref()
                .is_some_and(|s| s.state == Plane1State::Cancelled)
        {
            retained.push(json!({
                "lease_id": lease.lease_id,
                "slug": lease.slug,
                "reason": "cancelled_preserved",
            }));
            continue;
        }

        // 2. Resolve terminal lineage: either direct lease.terminal_sha OR a terminal
        // descendant via supersedes_id / repair_of_id chains!
        let lineage_terminal = match &linked_sub {
            Some(sub) => resolve_terminal_descendant(&ro, sub, repo_cfg)?,
            None => None,
        };
        let mut allowed_heads = Vec::new();
        if let Some(t_sha) = &lease.terminal_sha {
            allowed_heads.push(t_sha.clone());
        }
        if let Some(desc) = &lineage_terminal {
            if let Some(sub) = &linked_sub {
                allowed_heads.push(sub.head_sha.clone());
            }
            if let Some(t_sha) = &desc.terminal_sha {
                allowed_heads.push(t_sha.clone());
            }
            allowed_heads.push(desc.head_sha.clone());
        }
        if allowed_heads.is_empty() {
            retained.push(json!({
                "lease_id": lease.lease_id,
                "slug": lease.slug,
                "reason": "no_terminal_sha",
            }));
            continue;
        }

        let wt_path = Path::new(&lease.worktree_path);
        if !wt_path.exists() {
            retained.push(json!({
                "lease_id": lease.lease_id,
                "slug": lease.slug,
                "reason": "worktree_missing",
            }));
            continue;
        }

        let head_sha = match vcs::rev(wt_path, "HEAD") {
            Ok(sha) => sha,
            Err(_) => {
                retained.push(json!({
                    "lease_id": lease.lease_id,
                    "slug": lease.slug,
                    "reason": "unreadable_head",
                }));
                continue;
            }
        };
        if !allowed_heads.contains(&head_sha) {
            retained.push(json!({
                "lease_id": lease.lease_id,
                "slug": lease.slug,
                "reason": "head_diverged_from_terminal_sha",
                "head_sha": head_sha,
                "terminal_sha": lease.terminal_sha,
            }));
            continue;
        }

        // 3. For Plane 2 repos, deploy_state MUST be `live` on either the submission or its landed descendant.
        let effective_sub = lineage_terminal.as_ref().or(linked_sub.as_ref());
        let deploy_state = effective_sub.and_then(|s| s.deploy_state.as_deref());
        if requires_plane2_live(repo_cfg, deploy_state) && deploy_state != Some("live") {
            retained.push(json!({
                "lease_id": lease.lease_id,
                "slug": lease.slug,
                "reason": "deploy_not_live",
                "deploy_state": deploy_state,
            }));
            continue;
        }

        // 4. Non-ignored working tree MUST be clean.
        if !is_worktree_clean(wt_path)? {
            if !args.dry_run && lease.state != LeaseState::RetainedDirty {
                let (_, seq) =
                    store.transition_lease(&lease.lease_id, LeaseState::RetainedDirty)?;
                if let Some(bus) = bus {
                    bus.publish(seq);
                }
            }
            retained.push(json!({
                "lease_id": lease.lease_id,
                "slug": lease.slug,
                "reason": "retained_dirty",
            }));
            continue;
        }

        // 5. Zero live `/proc/*/cwd` AND `/proc/*/fd` holders; if held, transition to `reclaiming`.
        let (cwd_pids, fd_pids, all_pids) = find_process_holders(wt_path);
        if !all_pids.is_empty() {
            if !args.dry_run && lease.state != LeaseState::Reclaiming {
                let (_, seq) = store.transition_lease(&lease.lease_id, LeaseState::Reclaiming)?;
                if let Some(bus) = bus {
                    bus.publish(seq);
                }
            }
            let reason = if !cwd_pids.is_empty() {
                "live_cwd_holders"
            } else {
                "live_fd_holders"
            };
            retained.push(json!({
                "lease_id": lease.lease_id,
                "slug": lease.slug,
                "reason": reason,
                "pids": all_pids,
                "cwd_pids": cwd_pids,
                "fd_pids": fd_pids,
                "lease_state": LeaseState::Reclaiming.as_str(),
            }));
            continue;
        }

        if args.dry_run {
            reaped.push(json!({
                "lease_id": lease.lease_id,
                "slug": lease.slug,
                "worktree_path": lease.worktree_path,
                "target_dir": lease.target_dir,
                "would_reap": true,
            }));
            continue;
        }

        let (_, seq1) = store.transition_lease(&lease.lease_id, LeaseState::Reclaiming)?;
        if let Some(bus) = bus {
            bus.publish(seq1);
        }

        // Re-check holders & cleanliness right before removal.
        if !find_process_holders(wt_path).2.is_empty() || !is_worktree_clean(wt_path)? {
            let next_state = if !is_worktree_clean(wt_path)? {
                LeaseState::RetainedDirty
            } else {
                LeaseState::Reclaiming
            };
            let (_, seq_back) = store.transition_lease(&lease.lease_id, next_state)?;
            if let Some(bus) = bus {
                bus.publish(seq_back);
            }
            retained.push(json!({
                "lease_id": lease.lease_id,
                "slug": lease.slug,
                "reason": "changed_during_reclaim",
            }));
            continue;
        }

        if let Err(err) = vcs::git(
            &repo_cfg.path,
            &["worktree", "remove", &lease.worktree_path],
        ) {
            let _ = store.transition_lease(&lease.lease_id, LeaseState::Active);
            bail!("reaping worktree {} failed: {err:#}", lease.worktree_path);
        }
        let target_dir = Path::new(&lease.target_dir);
        if target_dir.exists() {
            fs::remove_dir_all(target_dir)?;
        }

        let (updated, seq2) = store.transition_lease(&lease.lease_id, LeaseState::Reaped)?;
        if let Some(bus) = bus {
            bus.publish(seq2);
        }
        reaped.push(json!({
            "lease_id": updated.lease_id,
            "slug": updated.slug,
            "worktree_path": updated.worktree_path,
            "target_dir": updated.target_dir,
            "released_ms": updated.released_ms,
        }));
    }

    Ok(json!({
        "ok": true,
        "dry_run": args.dry_run,
        "reaped": reaped,
        "retained": retained,
        "swept_ephemerals": swept_ephemerals,
    }))
}
