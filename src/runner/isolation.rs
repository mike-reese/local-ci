use super::{plan_dependencies, prepare_mountpoints, success, Request, SandboxPaths};
use anyhow::{ensure, Context, Result};
use rustix::fs::{open, openat2, Mode, OFlags, ResolveFlags};
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{chown, DirBuilderExt, MetadataExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub(crate) fn create_scratch(dir: &Path, builder: u32) -> Result<()> {
    let tmp = dir.join("tmp");
    fs::DirBuilder::new().mode(0o700).create(&tmp)?;
    chown(tmp, Some(builder), None)?;
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Fetch,
    Build,
}

pub(crate) fn require_disk_storage(dir: &File) -> Result<()> {
    const RAMFS_MAGIC: u32 = 0x8584_58f6;
    let magic = rustix::fs::fstatfs(dir)?.f_type as u32;
    ensure!(
        magic != libc::TMPFS_MAGIC as u32 && magic != RAMFS_MAGIC,
        "job scratch requires disk storage"
    );
    Ok(())
}

fn phase_scratch(dir: &Path, phase: Phase) -> Result<PathBuf> {
    let root = dir.join("tmp");
    let parent = open(
        dir,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let fd = File::from(
        openat2(
            &parent,
            "tmp",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
        )
        .context("opening private job scratch on the job volume")?,
    );
    let meta = fd.metadata()?;
    ensure!(
        root.canonicalize()? == root
            && meta.uid() == rustix::process::geteuid().as_raw()
            && meta.mode() & 0o777 == 0o700,
        "invalid private job scratch"
    );
    require_disk_storage(&fd)?;
    let name = match phase {
        Phase::Fetch => "fetch",
        Phase::Build => "build",
    };
    rustix::fs::mkdirat(&fd, name, Mode::RWXU)?;
    Ok(root.join(name))
}

fn namespace(dir: &Path, target: &Path, phase: Phase) -> Result<Command> {
    let targets = target
        .parent()
        .and_then(Path::parent)
        .context("invalid CI target")?;
    let paths = SandboxPaths::canonical();
    let tmp = phase_scratch(dir, phase)?;
    let mut command = Command::new("/usr/bin/bwrap");
    command.env_clear().stdin(Stdio::null()).args([
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--die-with-parent",
        "--new-session",
    ]);
    if phase == Phase::Build {
        command.arg("--unshare-net");
    }
    for path in ["/usr", "/bin", "/lib"] {
        command.args(["--ro-bind", path, path]);
    }
    for path in [
        "/lib64",
        "/etc/passwd",
        "/etc/group",
        "/etc/ld.so.cache",
        "/etc/nsswitch.conf",
        "/etc/hosts",
        "/etc/resolv.conf",
        "/etc/ssl/certs",
        "/etc/ca-certificates/extracted",
        "/etc/pki/ca-trust/extracted",
        "/etc/fonts",
        "/etc/alternatives",
        "/etc/localtime",
        "/sys/fs/cgroup",
    ] {
        command.args(["--ro-bind-try", path, path]);
    }
    command
        .args(["--dev", "/dev", "--proc", "/proc", "--tmpfs", "/run"])
        .args(["--remount-ro", "/run"])
        .arg("--tmpfs")
        .arg(targets)
        .arg("--remount-ro")
        .arg(targets)
        .arg("--bind")
        .arg(tmp)
        .arg("/tmp")
        .arg("--dir")
        .arg(&paths.root)
        .arg(if phase == Phase::Fetch {
            "--ro-bind"
        } else {
            "--bind"
        })
        .arg(dir.join("src"))
        .arg(&paths.src)
        .arg("--bind")
        .arg(target)
        .arg(&paths.target);

    // A socket inherited from the service manager would remain connected across
    // unshare. Mark every non-stdio descriptor in the child close-on-exec.
    // SAFETY: the pre-exec hook makes only a raw syscall and checks errno.
    unsafe {
        command.pre_exec(|| {
            if libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) == -1
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(command)
}

pub(crate) fn prepare(data: &Path, dir: &Path, req: &Request) -> Result<Command> {
    if let Some(fetch) = &req.network_fetch {
        let (program, args) = fetch.argv()?;
        let paths = SandboxPaths::canonical();
        let mut command = namespace(dir, &req.target, Phase::Fetch)?;
        success(
            command
                .env("PATH", "/usr/bin:/bin")
                .env("HOME", "/tmp")
                .env("TMPDIR", "/tmp")
                .env("GIT_TERMINAL_PROMPT", "0")
                .env("CARGO_TARGET_DIR", &paths.target)
                .env("LOCAL_CI_SOURCE_DIR", &paths.src)
                .args(["--chdir", "/tmp"])
                .arg("--")
                .arg(program)
                .args(args),
        )?;
    }
    sandbox(data, dir, &req.target, req.pnpm)
}

pub(crate) fn sandbox(data: &Path, dir: &Path, target: &Path, pnpm: bool) -> Result<Command> {
    let paths = SandboxPaths::canonical();
    let plan = plan_dependencies(data, &paths.out, pnpm)?;
    prepare_mountpoints(&dir.join("out"), target, &paths.out, &plan)?;
    let mut command = namespace(dir, target, Phase::Build)?;
    command
        .arg("--ro-bind")
        .arg(dir.join("request.json"))
        .arg(paths.root.join("request.json"))
        .arg("--bind")
        .arg(dir.join("out"))
        .arg(&paths.out)
        .arg("--bind")
        .arg(target.join("cargo-registry-src"))
        .arg(&paths.cargo_registry_src);
    for (src, dest) in &plan.ro_binds {
        command.arg("--ro-bind").arg(src).arg(dest);
    }
    for key in [
        "LOCAL_CI_BUILDER_USER",
        "SCCACHE_LOCAL_RW_MODE",
        "SCCACHE_MAX_FRAME_LENGTH",
    ] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    for (key, mode) in [("RUSTUP_HOME", "--ro-bind"), ("SCCACHE_DIR", "--bind")] {
        if let Some(value) = std::env::var_os(key) {
            let path = PathBuf::from(value);
            ensure!(
                path.is_absolute()
                    && path.parent().is_some()
                    && path.canonicalize()? == path
                    && path.is_dir()
                    && !path.starts_with("/tmp")
                    && !path.starts_with("/run")
                    && !["jobs", "cache/targets", "cache/dependencies"]
                        .iter()
                        .any(|key| {
                            let protected = data.join(key);
                            path.starts_with(&protected) || protected.starts_with(&path)
                        }),
                "invalid service cache path for {key}"
            );
            if !path.starts_with("/usr") || mode == "--bind" {
                command.arg(mode).arg(&path).arg(&path);
            }
            command.env(key, path);
        }
    }
    command.arg("--chdir").arg(&paths.root).arg("--");
    Ok(command)
}
