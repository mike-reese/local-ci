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
    rustix::fs::fchown(dir, Some(rustix::process::geteuid()), None)?;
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
    report.after = report.before;
    for (_, path, bytes, _lease) in candidates {
        if report.after <= limit {
            break;
        }
        if !dry_run {
            fs::remove_dir_all(&path)?;
        }
        report.removed.push(path);
        report.after -= bytes;
    }
    Ok(report)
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
