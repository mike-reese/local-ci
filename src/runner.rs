use crate::config::{
    atomic, broker_socket_path, builder_user_name, hash_file, read_json, root_owned, uid,
    ArtifactSpec, DeployRules, Repo, BIN, DATA, ETC,
};
use crate::receipt::{Identity, Revision, Scope};
use crate::{gc, vcs};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{chown, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeployKind {
    Nothing,
    Web,
    #[default]
    Restart,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PriorSeal {
    pub passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub job_id: Option<u64>,
    #[serde(default)]
    pub deploy_kind: DeployKind,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub job_id: u64,
    pub identity: Identity,
    pub target: PathBuf,
    pub steps: Vec<Vec<String>>,
    #[serde(default)]
    pub prior: PriorSeal,
    #[serde(default)]
    pub pnpm: bool,
    #[serde(default)]
    pub incremental: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threads: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broker_socket: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifacts: Option<ArtifactSpec>,
}

pub(crate) fn classify_deploy_paths<'a>(
    paths: impl IntoIterator<Item = &'a str>,
    rules: &DeployRules,
) -> DeployKind {
    let mut kind = DeployKind::Nothing;
    for path in paths {
        if path.is_empty()
            || rules
                .noop_prefixes
                .iter()
                .any(|prefix| path.starts_with(prefix.as_str()))
            || rules
                .noop_suffixes
                .iter()
                .any(|suffix| path.ends_with(suffix.as_str()))
        {
            continue;
        }
        if rules
            .web_prefixes
            .iter()
            .any(|prefix| path.starts_with(prefix.as_str()))
        {
            kind = DeployKind::Web;
            continue;
        }
        return DeployKind::Restart;
    }
    kind
}

fn expand_step(step: &[String], r: &Revision) -> Vec<String> {
    step.iter()
        .map(|arg| {
            arg.replace("{sha}", &r.sha)
                .replace("{prior_sha}", &r.prior_sha)
        })
        .collect()
}

pub fn steps(repo: &Repo, id: &Identity) -> Vec<Vec<String>> {
    let r = &id.revision;
    let full = r.scope == Scope::Landed;
    let raw = if !full && !repo.review_steps.is_empty() {
        repo.review_steps.clone()
    } else if !full && !repo.review.is_empty() {
        vec![repo.review.clone()]
    } else if !repo.steps.is_empty() {
        repo.steps.clone()
    } else {
        vec![repo.check.clone()]
    };
    raw.iter().map(|step| expand_step(step, r)).collect()
}

pub(crate) fn grant(
    path: &Path,
    repo: &str,
    requested_threads: Option<usize>,
    requested_memory_mib: Option<u64>,
) -> Result<(UnixStream, u64)> {
    let mut stream = UnixStream::connect(path).context("connecting to the compute broker")?;
    let avail = std::thread::available_parallelism()?.get();
    let threads = requested_threads
        .map(|t| t.min(avail))
        .unwrap_or_else(|| avail.min(4))
        .max(1);
    let memory_mib = requested_memory_mib.unwrap_or(4_096);
    writeln!(
        stream,
        "{}",
        json!({"op":"acquire","threads":threads,"memory_mib":memory_mib,"label":format!("local-ci/{repo}")})
    )?;
    let mut line = String::new();
    BufReader::new(&stream).read_line(&mut line)?;
    let grant: serde_json::Value = serde_json::from_str(&line)?;
    let jobs = grant["granted_threads"]
        .as_u64()
        .context("missing broker grant")?;
    ensure!(
        grant["role"] == "ci"
            && jobs > 0
            && jobs <= threads as u64
            && grant["granted_memory_mib"].as_u64().is_some_and(|v| v > 0),
        "invalid CI lease"
    );
    Ok((stream, jobs))
}

pub fn worker(job_id: u64) -> Result<()> {
    let builder_user = builder_user_name();
    ensure!(
        job_id > 0 && rustix::process::geteuid().as_raw() == uid(&builder_user)?,
        "worker requires the {builder_user} account"
    );
    ensure!(
        File::open(Path::new(ETC).join("ci-signer.key")).is_err(),
        "builder can read signer key"
    );
    let dir = Path::new(DATA).join("jobs").join(job_id.to_string());
    let path = dir.join("request.json");
    root_owned(&path, false)?;
    let req: Request = read_json(&path)?;
    ensure!(req.job_id == job_id, "wrong worker request");
    let broker_sock = req.broker_socket.clone().unwrap_or_else(broker_socket_path);
    let (_permit, jobs) = if broker_sock.exists() {
        let (stream, granted) = grant(
            &broker_sock,
            &req.identity.revision.repo,
            req.threads,
            req.memory_mib,
        )?;
        (Some(stream), granted)
    } else {
        let avail = std::thread::available_parallelism()?.get();
        let jobs = req
            .threads
            .map(|t| t.min(avail))
            .unwrap_or_else(|| avail.min(4))
            .max(1) as u64;
        (None, jobs)
    };
    let broker_dir = broker_sock.parent();
    let mut command = sandbox(Path::new(DATA), &dir, &req.target, req.pnpm, broker_dir)?;
    success(
        command
            .arg(BIN)
            .arg("worker-steps")
            .arg(job_id.to_string())
            .arg(jobs.to_string())
            .arg(hash_file(&path)?),
    )
}

pub(crate) const WORK_ROOT: &str = "/tmp/ci";
const SOURCE_MTIMES: &str = ".source-mtimes.json";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceMtime {
    oid: String,
    sec: i64,
    nsec: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SandboxPaths {
    pub root: PathBuf,
    pub src: PathBuf,
    pub out: PathBuf,
    pub target: PathBuf,
    pub tmp: PathBuf,
    pub cargo_home: PathBuf,
    pub cargo_registry_index: PathBuf,
    pub cargo_registry_cache: PathBuf,
    pub cargo_registry_src: PathBuf,
    pub pnpm: PathBuf,
    pub npm_cache: PathBuf,
    pub sccache_uds: PathBuf,
}

impl SandboxPaths {
    pub(crate) fn canonical() -> Self {
        Self::from_roots(Path::new(WORK_ROOT), Path::new(WORK_ROOT).join("target"))
    }

    pub(crate) fn from_roots(dir: &Path, target: PathBuf) -> Self {
        let out = dir.join("out");
        let tmp = out.join("tmp");
        let cargo_home = out.join("cargo-home");
        let registry = cargo_home.join("registry");
        Self {
            root: dir.to_path_buf(),
            src: dir.join("src"),
            tmp: tmp.clone(),
            sccache_uds: tmp.join("sccache.sock"),
            cargo_registry_index: registry.join("index"),
            cargo_registry_cache: registry.join("cache"),
            cargo_registry_src: registry.join("src"),
            cargo_home,
            pnpm: out.join("pnpm"),
            npm_cache: out.join("npm-cache"),
            out,
            target,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DependencyPlan {
    pub ro_binds: Vec<(PathBuf, PathBuf)>,
    pub writable_copies: Vec<(PathBuf, PathBuf)>,
}

fn validate_store_tree(source: &Path) -> Result<()> {
    ensure!(
        source.symlink_metadata()?.is_dir(),
        "invalid dependency store"
    );
    for entry in walkdir::WalkDir::new(source).follow_root_links(false) {
        let entry = entry?;
        ensure!(
            entry.file_type().is_dir() || entry.file_type().is_file(),
            "invalid dependency entry"
        );
    }
    Ok(())
}

pub(crate) fn plan_dependencies(
    data: &Path,
    sandbox_out: &Path,
    pnpm: bool,
) -> Result<DependencyPlan> {
    let seeds = data.join("cache/dependencies");
    let registry = seeds.join("cargo/registry");
    ensure!(
        registry.symlink_metadata()?.is_dir(),
        "invalid Cargo registry"
    );
    let mut ro_binds = Vec::new();
    let mut writable_copies = Vec::new();
    for name in ["index", "cache"] {
        let src = registry.join(name);
        validate_store_tree(&src)?;
        ro_binds.push((src, sandbox_out.join("cargo-home/registry").join(name)));
    }
    if pnpm {
        let pnpm_root = seeds.join("pnpm");
        ensure!(
            pnpm_root.symlink_metadata()?.is_dir(),
            "missing versioned pnpm store"
        );
        let mut versions = Vec::new();
        for item in fs::read_dir(&pnpm_root)? {
            let item = item?;
            let name = item.file_name();
            if name
                .to_str()
                .and_then(|s| s.strip_prefix('v'))
                .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            {
                versions.push((name, item.path()));
            }
        }
        versions.sort_by(|a, b| a.0.cmp(&b.0));
        ensure!(!versions.is_empty(), "missing versioned pnpm store");
        for (version, version_path) in versions {
            ensure!(
                version_path.symlink_metadata()?.is_dir(),
                "invalid dependency store"
            );
            let mut children = Vec::new();
            for child in fs::read_dir(&version_path)? {
                let child = child?;
                children.push((child.file_name(), child.path(), child.file_type()?));
            }
            children.sort_by(|a, b| a.0.cmp(&b.0));
            ensure!(!children.is_empty(), "empty versioned pnpm store");
            for (child_name, child_path, kind) in children {
                let dest = sandbox_out.join("pnpm").join(&version).join(&child_name);
                if kind.is_dir() {
                    validate_store_tree(&child_path)?;
                    ro_binds.push((child_path, dest));
                } else {
                    ensure!(kind.is_file(), "invalid dependency entry");
                    writable_copies.push((child_path, dest));
                }
            }
        }
    }
    Ok(DependencyPlan {
        ro_binds,
        writable_copies,
    })
}

fn copy_regular_file(source: &Path, dest: &Path) -> Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::copy(source, dest)?;
    let executable = source.symlink_metadata()?.mode() & 0o111 != 0;
    fs::set_permissions(
        dest,
        fs::Permissions::from_mode(if executable { 0o700 } else { 0o600 }),
    )?;
    Ok(())
}

#[cfg(test)]
fn copy_store(source: &Path, dest: &Path) -> Result<()> {
    validate_store_tree(source)?;
    for entry in walkdir::WalkDir::new(source).follow_root_links(false) {
        let entry = entry?;
        let path = dest.join(entry.path().strip_prefix(source)?);
        if entry.file_type().is_dir() {
            fs::create_dir_all(path)?;
        } else {
            copy_regular_file(entry.path(), &path)?;
        }
    }
    Ok(())
}

fn prepare_mountpoints(
    host_out: &Path,
    host_target: &Path,
    sandbox_out: &Path,
    plan: &DependencyPlan,
) -> Result<()> {
    let persistent_registry_src = host_target.join("cargo-registry-src");
    fs::create_dir_all(&persistent_registry_src)?;
    ensure!(
        persistent_registry_src.symlink_metadata()?.is_dir(),
        "invalid persistent Cargo registry src"
    );
    fs::create_dir_all(host_out.join("cargo-home/registry/src"))?;
    for (_, dest) in &plan.ro_binds {
        let rel = dest
            .strip_prefix(sandbox_out)
            .context("dependency mount escapes sandbox out")?;
        fs::create_dir_all(host_out.join(rel))?;
    }
    for (src, dest) in &plan.writable_copies {
        let rel = dest
            .strip_prefix(sandbox_out)
            .context("dependency copy escapes sandbox out")?;
        copy_regular_file(src, &host_out.join(rel))?;
    }
    Ok(())
}

pub(crate) fn sandbox(
    data: &Path,
    dir: &Path,
    target: &Path,
    pnpm: bool,
    broker_dir: Option<&Path>,
) -> Result<Command> {
    let targets = target
        .parent()
        .and_then(Path::parent)
        .context("invalid CI target")?;
    let paths = SandboxPaths::canonical();
    let plan = plan_dependencies(data, &paths.out, pnpm)?;
    prepare_mountpoints(&dir.join("out"), target, &paths.out, &plan)?;
    let mut command = Command::new("/usr/bin/bwrap");
    command
        .args([
            "--unshare-user",
            "--unshare-pid",
            "--die-with-parent",
            "--bind",
            "/",
            "/",
            "--dev-bind",
            "/dev",
            "/dev",
            "--proc",
            "/proc",
            "--tmpfs",
        ])
        .arg(targets);
    if let Some(dir) = broker_dir.filter(|d| d.is_dir()) {
        command.arg("--tmpfs").arg(dir);
    }
    command
        .arg("--dir")
        .arg(&paths.root)
        .arg("--bind")
        .arg(dir.join("src"))
        .arg(&paths.src)
        .arg("--bind")
        .arg(dir.join("out"))
        .arg(&paths.out)
        .arg("--bind")
        .arg(target)
        .arg(&paths.target)
        .arg("--bind")
        .arg(target.join("cargo-registry-src"))
        .arg(&paths.cargo_registry_src);
    for (src, dest) in &plan.ro_binds {
        command.arg("--ro-bind").arg(src).arg(dest);
    }
    command.arg("--");
    Ok(command)
}

pub fn worker_steps(job_id: u64, jobs: u64, request_digest: &str) -> Result<()> {
    let builder_user = builder_user_name();
    ensure!(
        job_id > 0 && jobs > 0 && rustix::process::geteuid().as_raw() == uid(&builder_user)?,
        "invalid isolated worker"
    );
    let dir = Path::new(DATA).join("jobs").join(job_id.to_string());
    let path = dir.join("request.json");
    let bytes = fs::read(path)?;
    ensure!(
        crate::config::digest(&bytes) == request_digest,
        "worker request changed"
    );
    let req: Request = serde_json::from_slice(&bytes)?;
    ensure!(
        req.job_id == job_id
            && req
                .target
                .starts_with(gc::root(Path::new(DATA), &req.identity.revision.repo)),
        "invalid isolated target"
    );
    execute_in(&SandboxPaths::canonical(), &req, jobs)
}

fn success(cmd: &mut Command) -> Result<()> {
    let status = cmd
        .status()
        .with_context(|| format!("starting {:?}", cmd.get_program()))?;
    ensure!(status.success(), "{:?} exited {status}", cmd.get_program());
    Ok(())
}

pub(crate) fn step_env(
    paths: &SandboxPaths,
    r: &Revision,
    jobs: u64,
    inherited: &BTreeMap<String, OsString>,
    prior_passed: bool,
    incremental: bool,
    extra_env: &BTreeMap<String, String>,
) -> BTreeMap<String, OsString> {
    let mut env = BTreeMap::new();
    for (k, v) in extra_env {
        env.insert(k.clone(), OsString::from(v));
    }
    let mut put = |k: &str, v: OsString| {
        env.insert(k.to_owned(), v);
    };
    put("CI", "true".into());
    put("HOME", paths.tmp.as_os_str().to_owned());
    put("TMPDIR", paths.tmp.as_os_str().to_owned());
    put(
        "PATH",
        "/usr/local/lib/local-ci/tools/bin:/usr/bin:/bin".into(),
    );
    put("GIT_TERMINAL_PROMPT", "0".into());
    put("GIT_CONFIG_NOSYSTEM", "1".into());
    put("CARGO_HOME", paths.cargo_home.as_os_str().to_owned());
    put("CARGO_NET_OFFLINE", "true".into());
    put("CARGO_TARGET_DIR", paths.target.as_os_str().to_owned());
    put("CARGO_BUILD_JOBS", jobs.to_string().into());
    put("RUST_TEST_THREADS", jobs.to_string().into());
    put(
        "CARGO_INCREMENTAL",
        if incremental { "1" } else { "0" }.into(),
    );
    put("CARGO_PROFILE_DEV_DEBUG", "0".into());
    put("EVERYSTATE_VERSION", "0.4.1".into());
    put("LOCAL_CI_NO_CHECK_CACHE", "1".into());
    put("LOCAL_CI_ISOLATED_TARGET", "1".into());
    put("LOCAL_CI_DIFF_BASE", r.prior_sha.clone().into());
    put("LOCAL_CI_BUILD_SHA", r.sha.clone().into());
    put("LOCAL_CI_JOBS", jobs.to_string().into());
    put(
        "LOCAL_CI_VERIFY_CACHE",
        paths.target.join("verify-cache").into_os_string(),
    );
    put(
        "LOCAL_CI_RUST_TEST_CACHE",
        paths.target.join("rust-test-cache").into_os_string(),
    );
    put(
        "LOCAL_CI_TSC_BUILDINFO",
        paths
            .target
            .join("web-cache/tsc.tsbuildinfo")
            .into_os_string(),
    );
    put(
        "LOCAL_CI_WEB_VENDOR_CACHE",
        paths.target.join("web-cache/vendor").into_os_string(),
    );
    put("SCCACHE_DIRECT", "false".into());
    put("npm_config_cache", paths.npm_cache.as_os_str().to_owned());
    for key in [
        "RUSTUP_HOME",
        "SCCACHE_DIR",
        "SCCACHE_LOCAL_RW_MODE",
        "SCCACHE_MAX_FRAME_LENGTH",
    ] {
        if let Some(val) = inherited.get(key) {
            put(key, val.clone());
        }
    }
    if inherited.contains_key("SCCACHE_DIR") || inherited.contains_key("SCCACHE_SERVER_UDS") {
        put(
            "SCCACHE_SERVER_UDS",
            paths.sccache_uds.as_os_str().to_owned(),
        );
    }
    if r.scope == Scope::Landed && !prior_passed {
        put("LOCAL_CI_FULL_GATE", "1".into());
    }
    if !incremental && inherited.contains_key("SCCACHE_DIR") {
        put("RUSTC_WRAPPER", "/usr/bin/sccache".into());
    }
    env
}

#[cfg(test)]
pub fn execute(dir: &Path, req: &Request, jobs: u64) -> Result<()> {
    let data = dir
        .ancestors()
        .nth(2)
        .context("missing CI data directory")?;
    let paths = SandboxPaths::from_roots(dir, req.target.clone());
    let plan = plan_dependencies(data, &paths.out, req.pnpm)?;
    fs::create_dir_all(&paths.cargo_registry_src)?;
    for (src, dest) in &plan.ro_binds {
        copy_store(src, dest)?;
    }
    for (src, dest) in &plan.writable_copies {
        copy_regular_file(src, dest)?;
    }
    execute_in(&paths, req, jobs)
}

fn set_mtime(path: &Path, sec: i64, nsec: u32) -> Result<()> {
    use rustix::fs::{utimensat, AtFlags, Timespec, Timestamps, CWD, UTIME_OMIT};
    let times = Timestamps {
        last_access: Timespec {
            tv_sec: 0,
            tv_nsec: UTIME_OMIT as _,
        },
        last_modification: Timespec {
            tv_sec: sec,
            tv_nsec: nsec as _,
        },
    };
    utimensat(CWD, path, &times, AtFlags::SYMLINK_NOFOLLOW)?;
    Ok(())
}

fn restore_source_mtimes(src: &Path, target: &Path) -> Result<BTreeMap<String, SourceMtime>> {
    let prev: BTreeMap<String, SourceMtime> = fs::read(target.join(SOURCE_MTIMES))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default();
    let raw = vcs::git_bytes(src, &["ls-tree", "-r", "-t", "-z", "HEAD"])?;
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    for record in raw.split(|&b| b == 0).filter(|r| !r.is_empty()) {
        let Some(tab) = record.iter().position(|&b| b == b'\t') else {
            continue;
        };
        let header = std::str::from_utf8(&record[..tab]).context("invalid ls-tree header")?;
        let mut parts = header.split(' ');
        let (Some(mode), Some(kind), Some(oid)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        if mode == "120000" {
            continue;
        }
        let path = PathBuf::from(std::ffi::OsStr::from_bytes(&record[tab + 1..]));
        let Some(key) = path.to_str().map(str::to_owned) else {
            continue;
        };
        match kind {
            "blob" => files.push((key, oid.to_owned())),
            "tree" => dirs.push((key, oid.to_owned())),
            _ => {}
        }
    }
    dirs.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let now_pair = (now.as_secs() as i64, now.subsec_nanos());
    let mut current = BTreeMap::new();
    let mut restored_any = false;
    for (rel, oid) in files.into_iter().chain(dirs) {
        let full = src.join(&rel);
        let Ok(meta) = full.symlink_metadata() else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if let Some(old) = prev.get(&rel) {
            if old.oid == oid
                && (old.sec, old.nsec) < now_pair
                && set_mtime(&full, old.sec, old.nsec).is_ok()
            {
                current.insert(rel, old.clone());
                restored_any = true;
                continue;
            }
        }
        current.insert(
            rel,
            SourceMtime {
                oid,
                sec: meta.mtime(),
                nsec: meta.mtime_nsec() as u32,
            },
        );
    }
    if restored_any {
        let _ = vcs::git(src, &["update-index", "-q", "--refresh"]);
    }
    Ok(current)
}

fn execute_in(paths: &SandboxPaths, req: &Request, jobs: u64) -> Result<()> {
    let r = &req.identity.revision;
    let src = &paths.src;
    let out = &paths.out;
    ensure!(
        !req.steps.is_empty()
            && vcs::rev(src, "HEAD")? == r.sha
            && vcs::git(src, &["rev-parse", "HEAD^{tree}"])? == r.tree
            && vcs::git(src, &["status", "--porcelain", "--ignored"])?.is_empty(),
        "incorrect or dirty CI source"
    );
    let source_mtimes = restore_source_mtimes(src, &paths.target)?;
    atomic(
        &paths.target.join(SOURCE_MTIMES),
        &serde_json::to_vec(&source_mtimes)?,
        0o600,
    )?;
    ensure!(
        paths.cargo_registry_index.symlink_metadata()?.is_dir()
            && paths.cargo_registry_cache.symlink_metadata()?.is_dir()
            && paths.cargo_registry_src.symlink_metadata()?.is_dir()
            && (!req.pnpm || paths.pnpm.symlink_metadata()?.is_dir()),
        "missing mounted dependency store"
    );
    fs::create_dir_all(&paths.tmp)?;
    fs::create_dir_all(paths.target.join("web-cache"))?;
    let inherited: BTreeMap<String, OsString> = std::env::vars_os()
        .filter_map(|(k, v)| k.into_string().ok().map(|k| (k, v)))
        .collect();
    let base_env = step_env(
        paths,
        r,
        jobs,
        &inherited,
        req.prior.passed,
        req.incremental,
        &req.env,
    );
    let build = |program: &str| {
        let mut cmd = Command::new(program);
        cmd.current_dir(src)
            .env_clear()
            .stdin(Stdio::null())
            .envs(&base_env);
        cmd
    };
    for step in &req.steps {
        let (program, args) = step.split_first().context("empty CI step")?;
        let mut cmd = build(program);
        cmd.args(args);
        if req.pnpm && program == "pnpm" {
            cmd.arg("--store-dir")
                .arg(&paths.pnpm)
                .arg("--config.minimum-release-age=0");
        }
        if program == "cargo" && args.iter().any(|arg| arg == "--release") {
            cmd.env("CARGO_INCREMENTAL", "0");
        }
        success(&mut cmd)?;
    }
    if r.scope == Scope::Landed {
        if let Some(artifacts) = &req.artifacts {
            ensure!(
                vcs::git(src, &["status", "--porcelain"])?.is_empty(),
                "source changed before artifact build"
            );
            let deploy_kind = if req.prior.passed && req.prior.job_id.is_some() {
                req.prior.deploy_kind
            } else {
                DeployKind::Restart
            };
            let codegen_bin = match deploy_kind {
                DeployKind::Nothing => None,
                DeployKind::Web => {
                    let prior_bin = out.join(format!(".prior-{}", artifacts.binary));
                    ensure!(
                        prior_bin.is_file(),
                        "missing staged prior sealed binary for web-only build"
                    );
                    Some(prior_bin)
                }
                DeployKind::Restart => {
                    let binary = out.join(&artifacts.binary);
                    if let Some((prog, args)) = artifacts.binary_build.split_first() {
                        success(build(prog).args(args).env("LOCAL_CI_DEPLOY_REPO", src))?;
                    }
                    if let Some(rel_out) = &artifacts.binary_output {
                        fs::copy(paths.target.join(rel_out), &binary)?;
                    }
                    if let Some(prefix) = &artifacts.version_prefix {
                        ensure!(
                            vcs::checked(
                                build(binary.to_str().context("invalid path")?).arg("--version"),
                            )? == format!("{prefix} {}", r.sha),
                            "wrong deploy binary version"
                        );
                    }
                    Some(binary)
                }
            };
            if let Some(codegen) = codegen_bin {
                if let Some((prog, args)) = artifacts.web_build.split_first() {
                    success(build(prog).args(args).env("LOCAL_CI_CODEGEN_BIN", &codegen))?;
                }
                verify_web(&src.join(&artifacts.web_dist), &r.sha)?;
                success(
                    build("/usr/bin/tar")
                        .args([
                            "--sort=name",
                            "--mtime=@0",
                            "--owner=0",
                            "--group=0",
                            "--numeric-owner",
                            "-cf",
                        ])
                        .arg(out.join(&artifacts.web_archive))
                        .args(["-C", &artifacts.web_dist, "."]),
                )?;
            }
        }
    }
    ensure!(
        vcs::rev(src, "HEAD")? == r.sha
            && vcs::git(src, &["diff", "--name-only", "HEAD"])?.is_empty(),
        "CI changed tracked files"
    );
    Ok(())
}

pub(crate) fn verify_web(dist: &Path, sha: &str) -> Result<()> {
    for entry in walkdir::WalkDir::new(dist).follow_root_links(false) {
        let kind = entry?.file_type();
        ensure!(
            kind.is_dir() || kind.is_file(),
            "web output must contain only regular files and directories"
        );
    }
    ensure!(dist.join("index.html").is_file(), "missing web entry");
    ensure!(
        fs::read_to_string(dist.join("build.txt"))?.trim_end() == sha,
        "wrong web build version"
    );
    Ok(())
}

pub fn stage(
    data: &Path,
    job: u64,
    id: &Identity,
    repo: &Repo,
    builder: u32,
    prior: PriorSeal,
    broker_socket: Option<PathBuf>,
) -> Result<(PathBuf, gc::Lease)> {
    let dir = data.join("jobs").join(job.to_string());
    fs::create_dir(&dir)?;
    let r = &id.revision;
    let src = dir.join("src");
    let out = dir.join("out");
    fs::create_dir(&out)?;
    vcs::checkout(&vcs::mirror_path(data, &r.repo), &src, &r.sha)?;
    if r.scope == Scope::Landed {
        for reference in [crate::config::MAIN, "refs/remotes/origin/main"] {
            vcs::git(&src, &["update-ref", reference, &r.sha])?;
        }
    }
    let target = gc::target(data, &src, r)?;
    let lease = gc::acquire(&target)?;
    if r.scope == Scope::Landed && prior.passed && prior.deploy_kind == DeployKind::Web {
        if let (Some(artifacts), Some(prev_job)) = (&repo.artifacts, prior.job_id) {
            let prev_bin = data
                .join("jobs")
                .join(prev_job.to_string())
                .join("sealed")
                .join(&artifacts.binary);
            let mut src_file = File::options()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&prev_bin)?;
            let meta = src_file.metadata()?;
            ensure!(
                meta.is_file()
                    && meta.nlink() == 1
                    && meta.mode() & 0o222 == 0
                    && meta.uid() == rustix::process::geteuid().as_raw()
                    && meta.len() > 0,
                "untrusted prior sealed binary"
            );
            let dst = out.join(format!(".prior-{}", artifacts.binary));
            let mut dst_file = File::create_new(&dst)?;
            ensure!(
                io::copy(&mut src_file, &mut dst_file)? == meta.len(),
                "short prior sealed binary copy"
            );
            dst_file.set_permissions(fs::Permissions::from_mode(0o555))?;
            dst_file.sync_all()?;
        }
    }
    let req = Request {
        job_id: job,
        identity: id.clone(),
        target: target.clone(),
        steps: steps(repo, id),
        prior,
        pnpm: repo.pnpm,
        incremental: repo.incremental,
        threads: repo.threads,
        memory_mib: repo.memory_mib,
        broker_socket,
        env: repo.env.clone(),
        artifacts: repo.artifacts.clone(),
    };
    atomic(&dir.join("request.json"), &serde_json::to_vec(&req)?, 0o444)?;
    for entry in walkdir::WalkDir::new(&src).follow_links(false) {
        std::os::unix::fs::lchown(entry?.path(), Some(builder), None)?;
    }
    chown(&out, Some(builder), None)?;
    fs::set_permissions(&target, fs::Permissions::from_mode(0o700))?;
    for path in [
        data.join("cache/targets"),
        gc::root(data, &r.repo),
        dir.clone(),
    ] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o711))?;
    }
    chown(&target, Some(builder), None)?;
    Ok((dir, lease))
}

pub fn unit(job: u64) -> String {
    format!("local-ci-runner@{job}.service")
}

fn scratch(data: &Path, job: u64) -> [PathBuf; 2] {
    let dir = data.join("jobs").join(job.to_string());
    [dir.join("src"), dir.join("out")]
}

pub fn has_scratch(data: &Path, job: u64) -> Result<bool> {
    let [src, out] = scratch(data, job);
    Ok(src.try_exists()? || out.try_exists()?)
}

pub fn cleanup(data: &Path, job: u64) -> Result<()> {
    for path in scratch(data, job) {
        if path.try_exists()? {
            fs::remove_dir_all(path)?;
        }
    }
    Ok(())
}

pub fn launch(job: u64) -> Result<()> {
    success(Command::new("/usr/bin/systemctl").args(["start", "--wait", &unit(job)]))
}

pub fn seal(
    data: &Path,
    job: u64,
    builder: u32,
    prior: &PriorSeal,
    artifacts: &ArtifactSpec,
) -> Result<(String, String)> {
    let parent = data.join("jobs").join(job.to_string());
    let dir = parent.join("out");
    ensure!(dir.symlink_metadata()?.is_dir(), "invalid builder output");
    let tmp = tempfile::tempdir_in(&parent)?;
    let mut hashes = Vec::new();
    let euid = rustix::process::geteuid().as_raw();
    let specs = [
        (artifacts.binary.as_str(), 0o555u32, true),
        (artifacts.web_archive.as_str(), 0o444u32, false),
    ];
    for (name, mode, is_binary) in specs {
        let reuse_prior = prior.passed
            && prior.job_id.is_some()
            && if is_binary {
                prior.deploy_kind != DeployKind::Restart
            } else {
                prior.deploy_kind == DeployKind::Nothing
            };
        let (source_path, expected_uid, require_readonly) = if reuse_prior {
            (
                data.join("jobs")
                    .join(prior.job_id.unwrap().to_string())
                    .join("sealed")
                    .join(name),
                euid,
                true,
            )
        } else {
            (dir.join(name), builder, false)
        };
        let mut source = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&source_path)?;
        let meta = source.metadata()?;
        ensure!(
            meta.is_file()
                && meta.nlink() == 1
                && meta.uid() == expected_uid
                && meta.len() > 0
                && (!require_readonly || meta.mode() & 0o222 == 0),
            "untrusted {name} artifact"
        );
        let dest = tmp.path().join(name);
        let mut file = File::create_new(&dest)?;
        ensure!(
            io::copy(&mut source, &mut file)? == meta.len(),
            "short artifact"
        );
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.sync_all()?;
        hashes.push(hash_file(&dest)?);
    }
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o555))?;
    File::open(tmp.path())?.sync_all()?;
    fs::rename(tmp.path(), parent.join("sealed"))?;
    File::open(parent)?.sync_all()?;
    let [rust, web] = hashes.try_into().unwrap();
    Ok((rust, web))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_mtimes_preserve_unchanged_and_bump_edited_or_reverted_files() -> Result<()> {
        let scratch = tempfile::tempdir()?;
        let mirror = scratch.path().join("origin");
        let target = scratch.path().join("target");
        fs::create_dir_all(&target)?;
        fs::create_dir_all(&mirror)?;
        vcs::git(&mirror, &["init", "--initial-branch=main"])?;

        let commit = |msg: &str| -> Result<String> {
            vcs::git(&mirror, &["add", "-A"])?;
            vcs::git(
                &mirror,
                &[
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.invalid",
                    "-c",
                    "commit.gpgsign=false",
                    "commit",
                    "-qm",
                    msg,
                ],
            )?;
            vcs::rev(&mirror, "HEAD")
        };

        fs::create_dir_all(mirror.join("sub"))?;
        fs::write(mirror.join("keep.rs"), "pub fn a() -> u32 { 1 }\n")?;
        fs::write(mirror.join("sub/edit.rs"), "pub fn b() -> u32 { 1 }\n")?;
        let sha1 = commit("v1")?;

        fs::write(mirror.join("sub/edit.rs"), "pub fn b() -> u32 { 2 }\n")?;
        let sha2 = commit("v2")?;

        fs::write(mirror.join("sub/edit.rs"), "pub fn b() -> u32 { 1 }\n")?;
        let sha3 = commit("v3-revert")?;

        let run = |name: &str, sha: &str| -> Result<(PathBuf, BTreeMap<String, SourceMtime>)> {
            let src = scratch.path().join(name);
            vcs::checkout(&mirror, &src, sha)?;
            let mtimes = restore_source_mtimes(&src, &target)?;
            atomic(
                &target.join(SOURCE_MTIMES),
                &serde_json::to_vec(&mtimes)?,
                0o600,
            )?;
            Ok((src, mtimes))
        };

        let (_, m1) = run("job1", &sha1)?;
        std::thread::sleep(std::time::Duration::from_millis(20));
        let (src2, m2) = run("job2", &sha2)?;
        assert_eq!(m2["keep.rs"], m1["keep.rs"]);
        assert_ne!(m2["sub/edit.rs"].oid, m1["sub/edit.rs"].oid);
        assert!(
            (m2["sub/edit.rs"].sec, m2["sub/edit.rs"].nsec)
                > (m1["sub/edit.rs"].sec, m1["sub/edit.rs"].nsec)
        );
        assert!(vcs::git(&src2, &["status", "--porcelain", "--ignored"])?.is_empty());

        std::thread::sleep(std::time::Duration::from_millis(20));
        let (src3, m3) = run("job3", &sha3)?;
        assert_eq!(m3["keep.rs"], m1["keep.rs"]);
        assert_eq!(m3["sub/edit.rs"].oid, m1["sub/edit.rs"].oid);
        assert!(
            (m3["sub/edit.rs"].sec, m3["sub/edit.rs"].nsec)
                > (m2["sub/edit.rs"].sec, m2["sub/edit.rs"].nsec)
        );
        assert!(vcs::git(&src3, &["status", "--porcelain", "--ignored"])?.is_empty());
        Ok(())
    }
}
