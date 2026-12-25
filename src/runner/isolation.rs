use super::{plan_dependencies, prepare_mountpoints, success, Request, SandboxPaths, WORK_ROOT};
use crate::config::{
    chown_if_needed, trusted_ancestor, trusted_owned, RuntimeLayout, TrustMode, DATA,
};
use anyhow::{ensure, Context, Result};
use rustix::fs::{open, openat2, Mode, OFlags, ResolveFlags};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub(crate) fn create_scratch(dir: &Path, builder: u32) -> Result<()> {
    let tmp = dir.join("tmp");
    fs::DirBuilder::new().mode(0o700).create(&tmp)?;
    chown_if_needed(&tmp, builder)?;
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

fn phase_scratch_with(dir: &Path, require_disk: bool, name: &str) -> Result<PathBuf> {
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
    if require_disk {
        require_disk_storage(&fd)?;
    }
    rustix::fs::mkdirat(&fd, name, Mode::RWXU)?;
    Ok(root.join(name))
}

fn namespace(dir: &Path, target: &Path, phase: Phase) -> Result<Command> {
    let name = match phase {
        Phase::Fetch => "fetch",
        Phase::Build => "build",
    };
    namespace_with(dir, target, phase, true, name)
}

fn apply_close_range_pre_exec(command: &mut Command) {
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
}

fn namespace_bwrap_args(
    dir: &Path,
    target: &Path,
    phase: Phase,
    require_disk: bool,
    scratch_name: &str,
) -> Result<Vec<OsString>> {
    let targets = target
        .parent()
        .and_then(Path::parent)
        .context("invalid CI target")?;
    let paths = SandboxPaths::canonical();
    let tmp = phase_scratch_with(dir, require_disk, scratch_name)?;
    let mut args: Vec<OsString> = vec![
        "--unshare-user".into(),
        "--unshare-pid".into(),
        "--unshare-ipc".into(),
        "--die-with-parent".into(),
        "--new-session".into(),
    ];
    if phase == Phase::Build {
        args.push("--unshare-net".into());
    }
    for path in ["/usr", "/bin", "/lib"] {
        args.push("--ro-bind".into());
        args.push(path.into());
        args.push(path.into());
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
        args.push("--ro-bind-try".into());
        args.push(path.into());
        args.push(path.into());
    }
    for flag in [
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/run",
        "--dir",
        "/run/systemd",
        "--remount-ro",
        "/run",
    ] {
        args.push(flag.into());
    }
    args.push("--tmpfs".into());
    args.push(targets.as_os_str().to_owned());
    args.push("--remount-ro".into());
    args.push(targets.as_os_str().to_owned());
    args.push("--bind".into());
    args.push(tmp.into_os_string());
    args.push("/tmp".into());
    args.push("--dir".into());
    args.push(paths.root.as_os_str().to_owned());
    args.push(
        if phase == Phase::Fetch {
            "--ro-bind"
        } else {
            "--bind"
        }
        .into(),
    );
    args.push(dir.join("src").into_os_string());
    args.push(paths.src.as_os_str().to_owned());
    args.push("--bind".into());
    args.push(target.as_os_str().to_owned());
    args.push(paths.target.as_os_str().to_owned());
    Ok(args)
}

fn namespace_with(
    dir: &Path,
    target: &Path,
    phase: Phase,
    require_disk: bool,
    scratch_name: &str,
) -> Result<Command> {
    let args = namespace_bwrap_args(dir, target, phase, require_disk, scratch_name)?;
    let mut command = Command::new("/usr/bin/bwrap");
    command.env_clear().stdin(Stdio::null()).args(args);
    apply_close_range_pre_exec(&mut command);
    Ok(command)
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

fn forbidden_etc_roots(etc: Option<&Path>) -> Vec<PathBuf> {
    let mut roots = vec![PathBuf::from(crate::config::ETC)];
    if let Some(etc_dir) = etc {
        roots.push(etc_dir.to_path_buf());
    }
    if let Ok(home) = crate::config::home() {
        roots.push(home.join(".config/local-ci"));
    }
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        roots.push(PathBuf::from(xdg).join("local-ci"));
    }
    roots
}

fn trusted_tools_bin_dir(bin: &Path, data: &Path, etc_roots: &[PathBuf]) -> Option<PathBuf> {
    let euid = rustix::process::geteuid().as_raw();
    let candidate = bin
        .parent()
        .map(Path::to_path_buf)
        .or_else(|| crate::config::home().ok().map(|h| h.join(".local/bin")))?;
    let canon = candidate.canonicalize().ok()?;
    if canon != candidate {
        return None;
    }
    if ["/usr", "/bin", "/lib", "/lib64", "/tmp", "/run"]
        .iter()
        .any(|p| canon.starts_with(p))
    {
        return None;
    }
    if paths_overlap(&canon, data) || etc_roots.iter().any(|r| paths_overlap(&canon, r)) {
        return None;
    }
    trusted_owned(&canon, true, euid).ok()?;
    for ancestor in canon.ancestors().skip(1) {
        trusted_ancestor(ancestor, euid).ok()?;
    }
    Some(canon)
}

pub(crate) fn prepare_for_worker(
    layout: &RuntimeLayout,
    dir: &Path,
    req: &Request,
    bin: &Path,
) -> Result<(Command, PathBuf)> {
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
    sandbox_with_worker(
        layout,
        dir,
        &req.target,
        req.pnpm,
        Some(bin),
        req.verification
            .as_ref()
            .map(|p| p.verification.compiler.as_path()),
    )
}

#[cfg(test)]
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

#[cfg(test)]
pub(crate) fn sandbox(data: &Path, dir: &Path, target: &Path, pnpm: bool) -> Result<Command> {
    let layout = RuntimeLayout {
        mode: TrustMode::current(),
        data: data.to_path_buf(),
        etc: PathBuf::from(crate::config::ETC),
        socket: PathBuf::from(crate::config::SOCKET),
        bin: PathBuf::from(crate::config::BIN),
    };
    Ok(sandbox_with_worker(&layout, dir, target, pnpm, None, None)?.0)
}

fn sandbox_with_worker(
    layout: &RuntimeLayout,
    dir: &Path,
    target: &Path,
    pnpm: bool,
    worker_bin: Option<&Path>,
    verification_compiler: Option<&Path>,
) -> Result<(Command, PathBuf)> {
    let data = &layout.data;
    let paths = SandboxPaths::canonical();
    let plan = plan_dependencies(data, &paths.out, pnpm)?;
    prepare_mountpoints(&dir.join("out"), target, &paths.out, &plan)?;
    let etc_roots = forbidden_etc_roots(Some(&layout.etc));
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
    let sandbox_bin = if let Some(bin) = worker_bin {
        if bin.starts_with("/usr/") || bin.starts_with("/bin/") {
            bin.to_path_buf()
        } else {
            let mounted = PathBuf::from(WORK_ROOT).join("local-ci");
            command.arg("--ro-bind").arg(bin).arg(&mounted);
            mounted
        }
    } else {
        PathBuf::from(crate::config::BIN)
    };
    if let Some(bin) = worker_bin {
        if let Some(tools_dir) = trusted_tools_bin_dir(bin, data, &etc_roots) {
            command
                .arg("--ro-bind")
                .arg(&tools_dir)
                .arg(&tools_dir)
                .env("LOCAL_CI_TOOLS_BIN", &tools_dir);
        }
    }
    if let Some(compiler) = verification_compiler {
        if !compiler.starts_with("/usr/")
            && !compiler.starts_with("/bin/")
            && !paths_overlap(compiler, data)
            && !etc_roots.iter().any(|r| paths_overlap(compiler, r))
        {
            command.arg("--ro-bind").arg(compiler).arg(compiler);
        }
    }
    if data != Path::new(DATA) {
        command.env("LOCAL_CI_DATA_DIR", data);
    }
    if layout.mode == TrustMode::User {
        command.env("LOCAL_CI_USER_MODE", "1");
    }
    if let Some(value) = std::env::var_os("LOCAL_CI_BUILDER_USER") {
        command.env("LOCAL_CI_BUILDER_USER", value);
    }
    if let Some(value) = std::env::var_os("RUSTUP_HOME") {
        let path = PathBuf::from(value);
        ensure!(
            path.is_absolute()
                && path.parent().is_some()
                && path.canonicalize()? == path
                && path.is_dir()
                && !path.starts_with("/tmp")
                && !path.starts_with("/run")
                && !etc_roots.iter().any(|r| paths_overlap(&path, r))
                && !["jobs", "cache/targets", "cache/dependencies"]
                    .iter()
                    .any(|key| {
                        let protected = data.join(key);
                        paths_overlap(&path, &protected)
                    }),
            "invalid service cache path for RUSTUP_HOME"
        );
        if !path.starts_with("/usr") {
            command.arg("--ro-bind").arg(&path).arg(&path);
        }
        command.env("RUSTUP_HOME", path);
    }
    command.arg("--chdir").arg(&paths.root).arg("--");
    Ok((command, sandbox_bin))
}

pub(crate) fn prepare_wave_fetch(dir: &Path, req: &Request, require_disk: bool) -> Result<()> {
    let Some(fetch) = &req.network_fetch else {
        return Ok(());
    };
    if require_disk {
        fetch.check_helper()?;
    }
    let (program, args) = fetch.argv()?;
    let paths = SandboxPaths::canonical();
    let mut command = namespace_with(dir, &req.target, Phase::Fetch, require_disk, "fetch")?;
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
    )
}

pub(crate) struct WaveStepSpec<'a> {
    pub layout: &'a RuntimeLayout,
    pub dir: &'a Path,
    pub req: &'a Request,
    pub step_idx: usize,
    pub require_disk: bool,
    pub step_env: &'a BTreeMap<String, OsString>,
    pub program: &'a str,
    pub args: &'a [OsString],
    pub unit_name: &'a str,
    pub use_systemd_run: bool,
    pub scope_exec_bin: Option<&'a Path>,
    pub peak_out: Option<&'a Path>,
}

pub(crate) fn wave_step_command(spec: &WaveStepSpec<'_>) -> Result<Command> {
    let layout = spec.layout;
    let dir = spec.dir;
    let req = spec.req;
    let step_idx = spec.step_idx;
    let require_disk = spec.require_disk;
    let data = &layout.data;
    let paths = SandboxPaths::canonical();
    let host_out = dir.join("out");
    let persistent_registry_src = req.target.join("cargo-registry-src");
    fs::create_dir_all(&persistent_registry_src)?;
    fs::create_dir_all(host_out.join("cargo-home/registry/src"))?;

    let dep_registry = data.join("cache/dependencies/cargo/registry");
    let dep_plan = if dep_registry.join("index").is_dir() && dep_registry.join("cache").is_dir() {
        let plan = plan_dependencies(data, &paths.out, req.pnpm)?;
        prepare_mountpoints(&host_out, &req.target, &paths.out, &plan)?;
        Some(plan)
    } else {
        fs::create_dir_all(host_out.join("cargo-home/registry/index"))?;
        fs::create_dir_all(host_out.join("cargo-home/registry/cache"))?;
        None
    };

    let etc_roots = forbidden_etc_roots(Some(&layout.etc));
    let mut bwrap_args = namespace_bwrap_args(
        dir,
        &req.target,
        Phase::Build,
        require_disk,
        &format!("build-{step_idx}"),
    )?;
    bwrap_args.push("--bind".into());
    bwrap_args.push(host_out.into_os_string());
    bwrap_args.push(paths.out.as_os_str().to_owned());
    bwrap_args.push("--bind".into());
    bwrap_args.push(persistent_registry_src.into_os_string());
    bwrap_args.push(paths.cargo_registry_src.as_os_str().to_owned());
    if let Some(plan) = &dep_plan {
        for (src, dest) in &plan.ro_binds {
            bwrap_args.push("--ro-bind".into());
            bwrap_args.push(src.as_os_str().to_owned());
            bwrap_args.push(dest.as_os_str().to_owned());
        }
    }

    let mut env_map = spec.step_env.clone();
    if let Some(tools_dir) = trusted_tools_bin_dir(&layout.bin, data, &etc_roots) {
        bwrap_args.push("--ro-bind".into());
        bwrap_args.push(tools_dir.as_os_str().to_owned());
        bwrap_args.push(tools_dir.as_os_str().to_owned());
        env_map
            .entry("LOCAL_CI_TOOLS_BIN".to_owned())
            .or_insert_with(|| tools_dir.into_os_string());
    }
    if let Some(compiler) = req
        .verification
        .as_ref()
        .map(|p| p.verification.compiler.as_path())
    {
        if !compiler.starts_with("/usr/")
            && !compiler.starts_with("/bin/")
            && !compiler.starts_with("/tmp/")
            && !paths_overlap(compiler, data)
            && !etc_roots.iter().any(|r| paths_overlap(compiler, r))
        {
            bwrap_args.push("--ro-bind".into());
            bwrap_args.push(compiler.as_os_str().to_owned());
            bwrap_args.push(compiler.as_os_str().to_owned());
        }
    }
    if let Some(value) = std::env::var_os("RUSTUP_HOME") {
        let path = PathBuf::from(value);
        if path.is_absolute()
            && path.parent().is_some()
            && path.canonicalize().is_ok_and(|c| c == path)
            && path.is_dir()
            && !path.starts_with("/tmp")
            && !path.starts_with("/run")
            && !etc_roots.iter().any(|r| paths_overlap(&path, r))
        {
            if !path.starts_with("/usr") {
                bwrap_args.push("--ro-bind".into());
                bwrap_args.push(path.as_os_str().to_owned());
                bwrap_args.push(path.as_os_str().to_owned());
            }
            env_map
                .entry("RUSTUP_HOME".to_owned())
                .or_insert_with(|| path.into_os_string());
        }
    }

    // Enforce V-06 sandbox environment invariance via bwrap --clearenv + explicit --setenv.
    bwrap_args.push("--clearenv".into());
    for (key, value) in &env_map {
        bwrap_args.push("--setenv".into());
        bwrap_args.push(OsString::from(key));
        bwrap_args.push(value.clone());
    }
    bwrap_args.push("--chdir".into());
    bwrap_args.push(paths.src.as_os_str().to_owned());
    bwrap_args.push("--".into());
    bwrap_args.push(OsString::from(spec.program));
    bwrap_args.extend(spec.args.iter().cloned());

    if spec.use_systemd_run {
        let prefix =
            crate::engine::plane1_slice_argv(&["__sentinel__".to_owned()], spec.unit_name, true);
        let mut command = Command::new(&prefix[0]);
        crate::engine::apply_minimal_systemd_manager_env(&mut command);
        command.stdin(Stdio::null());
        command.args(&prefix[1..prefix.len() - 1]);
        if let (Some(scope_bin), Some(peak_out)) = (spec.scope_exec_bin, spec.peak_out) {
            command
                .arg(scope_bin)
                .arg("__scope-exec")
                .arg("--peak-out")
                .arg(peak_out)
                .arg("--");
        }
        command.arg("/usr/bin/bwrap").args(bwrap_args);
        apply_close_range_pre_exec(&mut command);
        Ok(command)
    } else {
        let mut command = Command::new("/usr/bin/bwrap");
        command.env_clear().stdin(Stdio::null()).args(bwrap_args);
        apply_close_range_pre_exec(&mut command);
        Ok(command)
    }
}
