use crate::config::{digest, hash_file, Repo};
use crate::receipt::{lower_hex, Revision};
use anyhow::{ensure, Context, Result};
use serde::Serialize;
use std::fs::{self, File, TryLockError};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

pub fn root(data: &Path, repo: &str) -> PathBuf {
    data.join("cache/targets").join(repo)
}

pub fn target(data: &Path, src: &Path, r: &Revision) -> Result<PathBuf> {
    let lock = src.join("Cargo.lock");
    let dependencies = if lock.try_exists()? {
        ensure!(lock.symlink_metadata()?.is_file(), "invalid Cargo.lock");
        hash_file(&lock)?
    } else {
        "no-lock".to_owned()
    };
    let key = digest(&serde_json::to_vec(&(r.scope, dependencies))?);
    Ok(root(data, &r.repo).join(key))
}

pub struct Lease(File);

impl std::ops::Deref for Lease {
    type Target = File;
    fn deref(&self) -> &File {
        &self.0
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

fn directory(path: &Path) -> Result<File> {
    Ok(File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?)
}

fn lock_dir(path: &Path) -> Result<Lease> {
    let dir = directory(path)?;
    dir.lock()?;
    Ok(Lease(dir))
}

fn try_lock_dir(path: &Path) -> std::result::Result<Lease, TryLockError> {
    let dir = directory(path).map_err(|e| TryLockError::Error(std::io::Error::other(e)))?;
    dir.try_lock()?;
    Ok(Lease(dir))
}

pub fn revoke(dir: &File) -> Result<()> {
    dir.set_permissions(fs::Permissions::from_mode(0o700))?;
    let euid = rustix::process::geteuid();
    if dir.metadata()?.uid() != euid.as_raw() {
        rustix::fs::fchown(dir, Some(euid), None)?;
    }
    Ok(())
}

pub fn recover(root: &Path) -> Result<()> {
    if !root.try_exists()? {
        return Ok(());
    }
    let _parent = lock_dir(root)?;
    for item in fs::read_dir(root)? {
        let item = item?;
        ensure!(
            lower_hex(&item.file_name().to_string_lossy(), 64),
            "unexpected target entry"
        );
        let lease = try_lock_dir(&item.path())?;
        revoke(&lease)?;
    }
    Ok(())
}

pub fn acquire(path: &Path) -> Result<Lease> {
    let parent = path.parent().unwrap();
    fs::create_dir_all(parent)?;
    let _index = lock_dir(parent)?;
    fs::create_dir_all(path)?;
    let lease = try_lock_dir(path)?;
    lease.set_modified(std::time::SystemTime::now())?;
    Ok(lease)
}

pub fn acquire_blocking(path: &Path) -> Result<Lease> {
    let parent = path.parent().unwrap();
    fs::create_dir_all(parent)?;
    let _index = lock_dir(parent)?;
    fs::create_dir_all(path)?;
    let lease = lock_dir(path)?;
    lease.set_modified(std::time::SystemTime::now())?;
    Ok(lease)
}

#[derive(Debug, Default, Serialize)]
pub struct Report {
    pub before: u64,
    pub after: u64,
    pub leased: usize,
    pub removed: Vec<PathBuf>,
    pub dry_run: bool,
}

pub fn budget(repo: &Repo) -> u64 {
    repo.max_bytes.unwrap_or(4 << 30)
}

pub fn prune(root: &Path, limit: u64, dry_run: bool) -> Result<Report> {
    prune_with_keep(root, limit, 0, dry_run)
}

pub fn prune_with_keep(
    root: &Path,
    limit: u64,
    keep_newest: usize,
    dry_run: bool,
) -> Result<Report> {
    let mut report = Report {
        dry_run,
        ..Default::default()
    };
    if !root.try_exists()? {
        return Ok(report);
    }
    let _index = lock_dir(root)?;
    let mut candidates = Vec::new();
    for item in fs::read_dir(root)? {
        let item = item?;
        let path = item.path();
        ensure!(
            item.file_type()?.is_dir() && lower_hex(&item.file_name().to_string_lossy(), 64),
            "unrecognized cache entry {}",
            path.display()
        );
        let lease = match try_lock_dir(&path) {
            Ok(lease) => Some(lease),
            Err(TryLockError::WouldBlock) => {
                report.leased += 1;
                None
            }
            Err(e) => return Err(e.into()),
        };
        let mut bytes = 0;
        for entry in WalkDir::new(&path)
            .same_file_system(true)
            .follow_links(false)
        {
            match entry {
                Ok(e) => match fs::symlink_metadata(e.path()) {
                    Ok(m) => bytes += m.blocks() * 512,
                    Err(e) if lease.is_none() && e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.into()),
                },
                Err(e)
                    if lease.is_none()
                        && e.io_error()
                            .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound) => {}
                Err(e) => return Err(e.into()),
            }
        }
        report.before += bytes;
        if let Some(lease) = lease {
            candidates.push((item.metadata()?.modified()?, path, bytes, lease));
        }
    }
    candidates.sort_by_key(|c| c.0);
    let evictable = candidates.len().saturating_sub(keep_newest);
    report.after = report.before;
    for (_, path, bytes, _lease) in candidates.into_iter().take(evictable) {
        if report.after <= limit {
            break;
        }
        if !dry_run {
            crate::runner::remove_dir_all_writable(&path)?;
        }
        report.removed.push(path);
        report.after -= bytes;
    }
    Ok(report)
}

#[derive(Debug, Default, Serialize)]
pub struct GlobalReport {
    pub before: u64,
    pub after: u64,
    pub leased: usize,
    pub removed: Vec<PathBuf>,
    pub dry_run: bool,
    pub max_total_bytes: Option<u64>,
    pub keep_newest_per_repo: usize,
    pub repos: std::collections::BTreeMap<String, Report>,
}

pub fn prune_all(
    data: &Path,
    registry: &crate::config::Registry,
    max_total_bytes: Option<u64>,
    keep_newest_per_repo: usize,
    dry_run: bool,
) -> Result<GlobalReport> {
    let targets_root = data.join("cache/targets");
    let mut repo_names: std::collections::BTreeSet<String> =
        registry.repos.keys().cloned().collect();
    if targets_root.try_exists()? {
        for item in fs::read_dir(&targets_root)? {
            let item = item?;
            if item.file_type()?.is_dir() {
                if let Some(name) = item.file_name().to_str() {
                    if crate::config::slug(name).is_ok() {
                        repo_names.insert(name.to_owned());
                    }
                }
            }
        }
    }

    let mut global = GlobalReport {
        dry_run,
        max_total_bytes,
        keep_newest_per_repo,
        ..Default::default()
    };

    // Pass 1: apply per-repo budget (honoring keep_newest_per_repo and active leases).
    for repo in &repo_names {
        let limit = registry.repos.get(repo).map(budget).unwrap_or(u64::MAX);
        let rep = prune_with_keep(&root(data, repo), limit, keep_newest_per_repo, dry_run)?;
        global.before += rep.before;
        global.after += rep.after;
        global.leased += rep.leased;
        global.removed.extend(rep.removed.iter().cloned());
        global.repos.insert(repo.clone(), rep);
    }

    // Pass 2: if a global cap is set and we are still over it, evict oldest
    // non-protected unleased entries across all repos.
    if let Some(total_limit) = max_total_bytes {
        if global.after > total_limit {
            let mut global_candidates = Vec::new();
            let mut locks = Vec::new();
            for repo in &repo_names {
                let repo_root = root(data, repo);
                if !repo_root.try_exists()? {
                    continue;
                }
                let index_lock = lock_dir(&repo_root)?;
                let mut repo_candidates = Vec::new();
                for item in fs::read_dir(&repo_root)? {
                    let item = item?;
                    let path = item.path();
                    if global.removed.contains(&path) {
                        continue;
                    }
                    ensure!(
                        item.file_type()?.is_dir()
                            && lower_hex(&item.file_name().to_string_lossy(), 64),
                        "unrecognized cache entry {}",
                        path.display()
                    );
                    let Ok(lease) = try_lock_dir(&path) else {
                        continue;
                    };
                    let mut bytes = 0;
                    for entry in WalkDir::new(&path)
                        .same_file_system(true)
                        .follow_links(false)
                    {
                        bytes += entry?.metadata()?.blocks() * 512;
                    }
                    repo_candidates.push((
                        item.metadata()?.modified()?,
                        repo.clone(),
                        path,
                        bytes,
                        lease,
                    ));
                }
                repo_candidates.sort_by_key(|c| c.0);
                let evictable = repo_candidates.len().saturating_sub(keep_newest_per_repo);
                global_candidates.extend(repo_candidates.into_iter().take(evictable));
                locks.push(index_lock);
            }
            global_candidates.sort_by_key(|c| c.0);
            for (_, repo, path, bytes, _lease) in global_candidates {
                if global.after <= total_limit {
                    break;
                }
                if !dry_run {
                    crate::runner::remove_dir_all_writable(&path)?;
                }
                global.after = global.after.saturating_sub(bytes);
                global.removed.push(path.clone());
                if let Some(rep) = global.repos.get_mut(&repo) {
                    rep.after = rep.after.saturating_sub(bytes);
                    rep.removed.push(path);
                }
            }
            drop(locks);
        }
    }

    Ok(global)
}

pub fn measure(path: &Path) -> Result<u64> {
    let dir =
        directory(path).with_context(|| format!("cannot measure target {}", path.display()))?;
    let before = dir.metadata()?;
    let mut bytes = 0;
    for entry in WalkDir::new(path)
        .same_file_system(true)
        .follow_links(false)
    {
        bytes += entry?.metadata()?.blocks() * 512;
    }
    let after = path.symlink_metadata()?;
    ensure!(
        after.is_dir() && before.dev() == after.dev() && before.ino() == after.ino(),
        "target changed during measurement"
    );
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn acquire_blocking_waits_for_active_lease_release() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let target = dir.path().join("repo").join("a".repeat(64));

        let lease1 = acquire(&target)?;
        assert!(
            acquire(&target).is_err(),
            "non-blocking acquire must fail while another lease holds the target"
        );

        let (tx, rx) = mpsc::channel();
        let target_clone = target.clone();
        let waiter = std::thread::spawn(move || -> Result<()> {
            let lease2 = acquire_blocking(&target_clone)?;
            tx.send(()).ok();
            drop(lease2);
            Ok(())
        });

        assert!(
            rx.recv_timeout(Duration::from_millis(80)).is_err(),
            "acquire_blocking should stay blocked while lease1 is held"
        );

        drop(lease1);
        rx.recv_timeout(Duration::from_secs(5))
            .context("acquire_blocking did not wake after lease1 dropped")?;
        waiter.join().expect("waiter thread panicked")?;
        Ok(())
    }
}
