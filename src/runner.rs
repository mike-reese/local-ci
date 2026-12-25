mod isolation;

use crate::config::{
    atomic, builder_user_name, chown_if_needed, digest, hash_file, lchown_if_needed, trusted_owned,
    uid, ArtifactSpec, DeployRules, NetworkFetch, Repo, RuntimeLayout, TrustMode, BIN, ETC,
};
use crate::receipt::{Identity, Revision, Scope};
use crate::{gc, vcs, verdict};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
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
    #[serde(default)]
    pub preparing: bool,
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
    pub network_fetch: Option<NetworkFetch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<verdict::Plan>,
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

pub(crate) fn affinity_jobs() -> Result<u64> {
    let cpus = rustix::thread::sched_getaffinity(None).context("reading worker CPU affinity")?;
    ensure!(cpus.count() > 0, "empty worker CPU affinity");
    Ok(u64::from(cpus.count()))
}

pub fn worker(job_id: u64) -> Result<()> {
    let euid = rustix::process::geteuid().as_raw();
    ensure!(job_id > 0 && euid != 0, "invalid worker invocation");
    let layout = RuntimeLayout::resolve()?;
    let dir = layout.data.join("jobs").join(job_id.to_string());
    let path = dir.join("request.json");
    let req_uid = path
        .symlink_metadata()
        .with_context(|| path.display().to_string())?
        .uid();
    ensure!(
        req_uid == 0 || req_uid == euid,
        "untrusted worker request owner"
    );
    trusted_owned(&path, false, req_uid)?;
    let (worker_layout, worker_bin) = if req_uid == 0 {
        let builder_user = builder_user_name();
        ensure!(
            euid == uid(&builder_user)?,
            "worker requires the {builder_user} account"
        );
        ensure!(
            File::open(Path::new(ETC).join("ci-signer.key")).is_err(),
            "builder can read signer key"
        );
        let bin = std::env::var_os("LOCAL_CI_BIN")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(BIN));
        let root_layout = RuntimeLayout {
            mode: TrustMode::Root,
            etc: PathBuf::from(ETC),
            ..layout
        };
        (root_layout, bin)
    } else {
        if let Ok(builder_user) = std::env::var("LOCAL_CI_BUILDER_USER") {
            if !builder_user.trim().is_empty() {
                ensure!(
                    euid == uid(&builder_user)?,
                    "worker requires the {builder_user} account"
                );
            }
        }
        let bin = layout.bin.clone();
        (layout, bin)
    };
    let bytes = fs::read(&path)?;
    let req: Request = serde_json::from_slice(&bytes)?;
    ensure!(req.job_id == job_id, "wrong worker request");
    if let Some(fetch) = &req.network_fetch {
        fetch.check_helper()?;
    }
    let (mut command, sandbox_bin) =
        isolation::prepare_for_worker(&worker_layout, &dir, &req, &worker_bin)?;
    let jobs = affinity_jobs()?;
    let status = command
        .arg(sandbox_bin)
        .arg("worker-steps")
        .arg(job_id.to_string())
        .arg(jobs.to_string())
        .arg(digest(&bytes))
        .status()?;
    verdict::record_exit(&dir, &req, status.code())?;
    ensure!(status.success(), "isolated worker exited {status}");
    Ok(())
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
            tmp,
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

pub(crate) fn check_storage(data: &Path, pnpm: bool) -> Result<()> {
    isolation::require_disk_storage(&File::open(data.join("jobs"))?)?;
    plan_dependencies(data, &SandboxPaths::canonical().out, pnpm)
        .context("validating offline dependency stores")?;
    Ok(())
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

pub(crate) use isolation::create_scratch;
#[cfg(test)]
pub(crate) use isolation::{prepare, prepare_for_worker, sandbox};

pub fn worker_steps(job_id: u64, jobs: u64, request_digest: &str) -> Result<()> {
    let euid = rustix::process::geteuid().as_raw();
    let user_mode = std::env::var("LOCAL_CI_USER_MODE").as_deref() == Ok("1");
    ensure!(
        job_id > 0 && jobs == affinity_jobs()? && euid != 0,
        "invalid isolated worker"
    );
    if !user_mode {
        let builder_user = builder_user_name();
        ensure!(euid == uid(&builder_user)?, "invalid isolated worker");
    } else if let Ok(builder_user) = std::env::var("LOCAL_CI_BUILDER_USER") {
        if !builder_user.trim().is_empty() {
            ensure!(euid == uid(&builder_user)?, "invalid isolated worker");
        }
    }
    ensure!(
        File::open(Path::new(ETC).join("ci-signer.key")).is_err(),
        "isolated worker can read signer key"
    );
    let data = std::env::var_os("LOCAL_CI_DATA_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(crate::config::DATA));
    let bytes = fs::read(Path::new(WORK_ROOT).join("request.json"))?;
    ensure!(digest(&bytes) == request_digest, "worker request changed");
    let req: Request = serde_json::from_slice(&bytes)?;
    ensure!(
        req.job_id == job_id
            && req
                .target
                .starts_with(gc::root(&data, &req.identity.revision.repo)),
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
    let mut path_entries: Vec<PathBuf> = Vec::new();
    let euid = rustix::process::geteuid().as_raw();
    if let Some(tools_bin) = inherited
        .get("LOCAL_CI_TOOLS_BIN")
        .filter(|v| !v.is_empty())
    {
        let dir = PathBuf::from(tools_bin);
        if dir.is_absolute() && trusted_owned(&dir, true, euid).is_ok() {
            path_entries.push(dir);
        }
    } else if let Ok(home_dir) = crate::config::home() {
        let local_bin = home_dir.join(".local/bin");
        if trusted_owned(&local_bin, true, euid).is_ok() {
            path_entries.push(local_bin);
        }
    }
    path_entries.push(PathBuf::from("/usr/local/lib/local-ci/tools/bin"));
    path_entries.push(PathBuf::from("/usr/bin"));
    path_entries.push(PathBuf::from("/bin"));
    let joined_path = std::env::join_paths(&path_entries)
        .unwrap_or_else(|_| OsString::from("/usr/local/lib/local-ci/tools/bin:/usr/bin:/bin"));
    put("PATH", joined_path);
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
        "LOCAL_CI_PROGRESS_PATH",
        paths.out.join("progress.json").into_os_string(),
    );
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
    put("npm_config_cache", paths.npm_cache.as_os_str().to_owned());
    for key in ["LOCAL_CI_USER_MODE", "RUSTUP_HOME"] {
        if let Some(val) = inherited.get(key).filter(|v| !v.is_empty()) {
            put(key, val.clone());
        }
    }
    if r.scope == Scope::Landed && !prior_passed {
        put("LOCAL_CI_FULL_GATE", "1".into());
    }
    env
}

pub(crate) fn wave_step_env(
    layout: &RuntimeLayout,
    paths: &SandboxPaths,
    req: &Request,
    jobs: u64,
    inherited: &BTreeMap<String, OsString>,
) -> BTreeMap<String, OsString> {
    let r = &req.identity.revision;
    let mut inherited = inherited.clone();
    if layout.mode == TrustMode::User {
        inherited.insert("LOCAL_CI_USER_MODE".into(), OsString::from("1"));
    }
    let mut base_env = step_env(
        paths,
        r,
        jobs,
        &inherited,
        req.prior.passed,
        req.incremental,
        &req.env,
    );
    base_env.insert("LOCAL_CI_PLANE".into(), OsString::from("1"));
    base_env.insert("LOCAL_CI_REPO".into(), OsString::from(&r.repo));
    base_env.insert("LOCAL_CI_DIFF_BASE".into(), OsString::from(&r.prior_sha));
    base_env.insert("LOCAL_CI_BUILD_SHA".into(), OsString::from(&r.sha));
    if layout.mode == TrustMode::User {
        base_env.insert("LOCAL_CI_USER_MODE".into(), OsString::from("1"));
    }
    base_env
}

pub(crate) struct SandboxedWaveOutput {
    pub report: Option<verdict::Envelope>,
    pub cgroup_peak_bytes: Option<u64>,
}

pub(crate) fn parse_proc_cgroup_v2_path(proc_cgroup: &str) -> Option<String> {
    for line in proc_cgroup.lines() {
        if let Some(rel) = line.strip_prefix("0::") {
            let trimmed = rel.trim();
            if !trimmed.is_empty() && trimmed.starts_with('/') {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

pub(crate) fn read_cgroup_memory_peak_from(
    proc_cgroup_path: &Path,
    cgroup_root: &Path,
) -> Option<u64> {
    let proc_text = fs::read_to_string(proc_cgroup_path).ok()?;
    let rel = parse_proc_cgroup_v2_path(&proc_text)?;
    let rel_trimmed = rel.trim_start_matches('/');
    if rel_trimmed.is_empty() {
        return None;
    }
    let peak_path = cgroup_root.join(rel_trimmed).join("memory.peak");
    let peak_text = fs::read_to_string(peak_path).ok()?;
    crate::live::parse_cgroup_u64(&peak_text)
}

fn write_peak_best_effort(peak_out: &Path, peak_bytes: u64) {
    let target = if peak_out.parent().is_some_and(|p| p.as_os_str().is_empty()) {
        Path::new(".").join(peak_out)
    } else {
        peak_out.to_path_buf()
    };
    let _ = atomic(&target, format!("{peak_bytes}\n").as_bytes(), 0o600);
}

fn is_local_ci_binary(path: &Path) -> bool {
    path.is_file()
        && path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| matches!(name, "local-ci" | "ci-guard"))
}

fn resolve_scope_exec_bin(layout: &RuntimeLayout) -> Option<PathBuf> {
    if is_local_ci_binary(&layout.bin) {
        return Some(layout.bin.clone());
    }
    std::env::current_exe()
        .ok()
        .filter(|exe| is_local_ci_binary(exe))
}

/// Internal helper invoked inside a transient `systemd-run --user --scope` unit.
/// Spawns the wrapped command (e.g. `bwrap`), waits for it to exit, reads the scope's
/// `memory.peak` from cgroupfs while still alive inside the scope (race-free), writes
/// it atomically to `peak_out` (best-effort), and exits with the child's exact status.
pub fn scope_exec(peak_out: &Path, command: &[OsString]) -> std::process::ExitCode {
    use std::os::unix::process::ExitStatusExt;
    let Some((program, args)) = command.split_first() else {
        eprintln!("local-ci __scope-exec: missing command");
        return std::process::ExitCode::from(2);
    };
    let status = match Command::new(program).args(args).status() {
        Ok(status) => status,
        Err(err) => {
            eprintln!(
                "local-ci __scope-exec: failed to spawn {}: {err}",
                Path::new(program).display()
            );
            return std::process::ExitCode::from(127);
        }
    };
    if let Some(peak) =
        read_cgroup_memory_peak_from(Path::new("/proc/self/cgroup"), Path::new("/sys/fs/cgroup"))
    {
        write_peak_best_effort(peak_out, peak);
    }
    if let Some(code) = status.code() {
        return std::process::ExitCode::from(code as u8);
    }
    if let Some(sig) = status.signal() {
        // Disable core dumps for this thin wrapper before re-raising the child signal.
        unsafe {
            let zero = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            let _ = libc::setrlimit(libc::RLIMIT_CORE, &zero);
            libc::signal(sig, libc::SIG_DFL);
            libc::raise(sig);
        }
        return std::process::ExitCode::from((128 + sig) as u8);
    }
    std::process::ExitCode::FAILURE
}

/// Runs Plane 1 wave verification steps inside `bwrap --unshare-net` (wrapped in a
/// transient `local-ci-land.slice` scope when `systemd-run --user --scope` is available,
/// with optional `Phase::Fetch` for `network_fetch`), canonical `/tmp/ci` mounts,
/// `LOCAL_CI_PLANE=1`, `LOCAL_CI_USER_MODE=1` in rootless mode, full `ci.verdict.v1`
/// verification, and race-free cgroup `memory.peak` capture.
pub(crate) fn execute_wave_sandboxed(
    layout: &RuntimeLayout,
    dir: &Path,
    req: &Request,
    require_disk: bool,
) -> Result<SandboxedWaveOutput> {
    let r = &req.identity.revision;
    let src = dir.join("src");
    let out = dir.join("out");
    ensure!(
        !req.steps.is_empty()
            && vcs::rev(&src, "HEAD")? == r.sha
            && vcs::git(&src, &["rev-parse", "HEAD^{tree}"])? == r.tree
            && vcs::git(&src, &["status", "--porcelain", "--ignored"])?.is_empty(),
        "incorrect or dirty CI source"
    );
    let source_mtimes = restore_source_mtimes(&src, &req.target)?;
    atomic(
        &req.target.join(SOURCE_MTIMES),
        &serde_json::to_vec(&source_mtimes)?,
        0o600,
    )?;
    isolation::prepare_wave_fetch(dir, req, require_disk)?;
    let host_tmp = out.join("tmp");
    fs::create_dir_all(&host_tmp)?;
    fs::set_permissions(&host_tmp, fs::Permissions::from_mode(0o700))?;
    fs::create_dir_all(req.target.join("web-cache"))?;

    let jobs = affinity_jobs().unwrap_or(1);
    let paths = SandboxPaths::canonical();
    let inherited: BTreeMap<String, OsString> = std::env::vars_os()
        .filter_map(|(k, v)| k.into_string().ok().map(|k| (k, v)))
        .collect();
    let base_env = wave_step_env(layout, &paths, req, jobs, &inherited);
    let use_systemd_run = crate::engine::plane1_systemd_run_available();
    let scope_exec_bin = if use_systemd_run {
        resolve_scope_exec_bin(layout)
    } else {
        None
    };

    let mut report = None;
    let mut max_cgroup_peak: Option<u64> = None;
    for (idx, step) in req.steps.iter().enumerate() {
        let (program, args) = step.split_first().context("empty verification step")?;
        crate::live::write_step_progress(
            &out,
            &crate::live::StepProgress {
                job_id: req.job_id,
                step_index: idx + 1,
                step_total: req.steps.len(),
                command: step.join(" "),
                started_at_unix: crate::live::now_unix(),
                stage: Some("plane1_wave".into()),
            },
        );
        let mut step_env = base_env.clone();
        let mut step_args: Vec<OsString> = args.iter().map(OsString::from).collect();
        if req.pnpm && program == "pnpm" {
            step_args.push("--store-dir".into());
            step_args.push(paths.pnpm.as_os_str().to_owned());
            step_args.push("--config.minimum-release-age=0".into());
        }
        if program == "cargo" && args.iter().any(|arg| arg == "--release") {
            step_env.insert("CARGO_INCREMENTAL".to_owned(), OsString::from("0"));
        }
        let is_verdict_step = req.verification.is_some() && idx + 1 == req.steps.len();
        if let Some(plan) = req.verification.as_ref().filter(|_| is_verdict_step) {
            ensure!(
                matches!(out.join(verdict::NAME).symlink_metadata(), Err(e) if e.kind() == io::ErrorKind::NotFound),
                "verdict path already exists"
            );
            ensure!(
                plan.verification.compiler_hash(false)? == plan.compiler_sha256,
                "compiler changed before verification"
            );
            for (k, v) in plan.env_pairs(req, &paths.out) {
                step_env.insert(k.to_owned(), v);
            }
        }
        let unit_name = crate::engine::plane1_scope_unit_name(&req.job_id.to_string(), idx);
        let peak_out = (use_systemd_run && scope_exec_bin.is_some())
            .then(|| dir.join("tmp").join(format!("scope-peak-{idx}.txt")));
        let mut cmd = isolation::wave_step_command(&isolation::WaveStepSpec {
            layout,
            dir,
            req,
            step_idx: idx,
            require_disk,
            step_env: &step_env,
            program,
            args: &step_args,
            unit_name: &unit_name,
            use_systemd_run,
            scope_exec_bin: scope_exec_bin.as_deref(),
            peak_out: peak_out.as_deref(),
        })?;
        let output = cmd
            .output()
            .with_context(|| format!("running sandboxed wave verification step {program}"))?;
        if let Some(peak_path) = peak_out.as_deref() {
            if let Ok(text) = fs::read_to_string(peak_path) {
                if let Some(peak) = crate::live::parse_cgroup_u64(&text) {
                    max_cgroup_peak = Some(max_cgroup_peak.map_or(peak, |cur| cur.max(peak)));
                }
            }
            let _ = fs::remove_file(peak_path);
        }
        if let Some(plan) = req.verification.as_ref().filter(|_| is_verdict_step) {
            let env_report = verdict::read(
                &out,
                Path::new(verdict::NAME),
                rustix::process::geteuid().as_raw(),
            )?;
            env_report.validate(req.job_id, &req.identity, plan)?;
            env_report.reconcile(output.status.code())?;
            verdict::check_binary(&src, &env_report, plan, rustix::process::geteuid().as_raw())?;
            if let Err(err) = env_report.verdict.into_result() {
                let sigs = env_report.failing_stage_signatures().join(",");
                let stderr = String::from_utf8_lossy(&output.stderr);
                anyhow::bail!("verification {err} [signatures={sigs}]: {}", stderr.trim());
            }
            report = Some(env_report);
        } else {
            ensure!(
                output.status.success(),
                "sandboxed step {program} exited {}:\nstdout:\n{}\nstderr:\n{}",
                output.status,
                String::from_utf8_lossy(&output.stdout).trim(),
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
    }
    ensure!(
        vcs::rev(&src, "HEAD")? == r.sha
            && vcs::git(&src, &["diff", "--name-only", "HEAD"])?.is_empty(),
        "CI changed tracked files"
    );
    Ok(SandboxedWaveOutput {
        report,
        cgroup_peak_bytes: max_cgroup_peak,
    })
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
    fs::set_permissions(&paths.tmp, fs::Permissions::from_mode(0o700))?;
    fs::create_dir_all(paths.target.join("web-cache"))?;
    let inherited: BTreeMap<String, OsString> = std::env::vars_os()
        .filter_map(|(k, v)| k.into_string().ok().map(|k| (k, v)))
        .collect();
    let mut base_env = step_env(
        paths,
        r,
        jobs,
        &inherited,
        req.prior.passed,
        req.incremental,
        &req.env,
    );
    if req.preparing {
        base_env
            .entry("LOCAL_CI_PLANE".into())
            .or_insert_with(|| OsString::from("1"));
    }
    let build = |program: &str| {
        let mut cmd = Command::new(program);
        cmd.current_dir(src)
            .env_clear()
            .stdin(Stdio::null())
            .envs(&base_env);
        cmd
    };
    for (index, step) in req.steps.iter().enumerate() {
        let (program, args) = step.split_first().context("empty CI step")?;
        crate::live::write_step_progress(
            out,
            &crate::live::StepProgress {
                job_id: req.job_id,
                step_index: index + 1,
                step_total: req.steps.len(),
                command: step.join(" "),
                started_at_unix: crate::live::now_unix(),
                stage: None,
            },
        );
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
        if let Some(plan) = req
            .verification
            .as_ref()
            .filter(|_| index + 1 == req.steps.len())
        {
            ensure!(
                matches!(out.join(verdict::NAME).symlink_metadata(), Err(e) if e.kind() == io::ErrorKind::NotFound),
                "verdict path already exists"
            );
            ensure!(
                plan.verification.compiler_hash(false)? == plan.compiler_sha256,
                "compiler changed before verification"
            );
            plan.environment(&mut cmd, req, out);
            let status = cmd.status()?;
            let report = verdict::read(
                out,
                Path::new(verdict::NAME),
                rustix::process::geteuid().as_raw(),
            )?;
            report.validate(req.job_id, &req.identity, plan)?;
            report.reconcile(status.code())?;
            verdict::check_binary(src, &report, plan, rustix::process::geteuid().as_raw())?;
            report.verdict.into_result()?;
        } else {
            success(&mut cmd)?;
        }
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
                    crate::live::write_step_progress(
                        out,
                        &crate::live::StepProgress {
                            job_id: req.job_id,
                            step_index: req.steps.len(),
                            step_total: req.steps.len(),
                            command: if artifacts.binary_build.is_empty() {
                                artifacts.binary.clone()
                            } else {
                                artifacts.binary_build.join(" ")
                            },
                            started_at_unix: crate::live::now_unix(),
                            stage: Some("artifact_build".into()),
                        },
                    );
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
                crate::live::write_step_progress(
                    out,
                    &crate::live::StepProgress {
                        job_id: req.job_id,
                        step_index: req.steps.len(),
                        step_total: req.steps.len(),
                        command: if artifacts.web_build.is_empty() {
                            artifacts.web_archive.clone()
                        } else {
                            artifacts.web_build.join(" ")
                        },
                        started_at_unix: crate::live::now_unix(),
                        stage: Some("web_build".into()),
                    },
                );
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
    preparing: bool,
) -> Result<(PathBuf, gc::Lease)> {
    let dir = data.join("jobs").join(job.to_string());
    fs::create_dir(&dir)?;
    let r = &id.revision;
    let src = dir.join("src");
    let out = dir.join("out");
    fs::create_dir(&out)?;
    isolation::create_scratch(&dir, builder)?;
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
    let mut req_env = repo.env.clone();
    if preparing {
        req_env
            .entry("LOCAL_CI_PLANE".to_owned())
            .or_insert_with(|| "1".to_owned());
    }
    let req = Request {
        job_id: job,
        preparing,
        identity: id.clone(),
        target: target.clone(),
        steps: steps(repo, id),
        prior,
        pnpm: repo.pnpm,
        incremental: repo.incremental,
        network_fetch: repo.network_fetch.clone(),
        verification: verdict::Plan::for_job(repo, id)?,
        env: req_env,
        artifacts: repo.artifacts.clone(),
    };
    atomic(&dir.join("request.json"), &serde_json::to_vec(&req)?, 0o444)?;
    for entry in walkdir::WalkDir::new(&src).follow_links(false) {
        lchown_if_needed(entry?.path(), builder)?;
    }
    chown_if_needed(&out, builder)?;
    fs::set_permissions(&target, fs::Permissions::from_mode(0o700))?;
    for path in [
        data.join("cache/targets"),
        gc::root(data, &r.repo),
        dir.clone(),
    ] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o711))?;
    }
    chown_if_needed(&target, builder)?;
    Ok((dir, lease))
}

pub fn unit(job: u64) -> String {
    format!("local-ci-runner@{job}.service")
}

fn scratch(data: &Path, job: u64) -> [PathBuf; 3] {
    let dir = data.join("jobs").join(job.to_string());
    [dir.join("src"), dir.join("out"), dir.join("tmp")]
}

pub fn has_scratch(data: &Path, job: u64) -> Result<bool> {
    for path in scratch(data, job) {
        match path.symlink_metadata() {
            Ok(_) => return Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(false)
}

fn make_dirs_writable(root: &Path) {
    let Ok(meta) = fs::symlink_metadata(root) else {
        return;
    };
    if !meta.file_type().is_dir() {
        return;
    }
    let mode = meta.permissions().mode();
    if mode & 0o700 != 0o700 {
        let _ = fs::set_permissions(root, fs::Permissions::from_mode(mode | 0o700));
    }
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if let Ok(child_meta) = fs::symlink_metadata(&path) {
                if child_meta.file_type().is_dir() {
                    make_dirs_writable(&path);
                }
            }
        }
    }
}

pub(crate) fn remove_dir_all_writable(path: &Path) -> io::Result<()> {
    match fs::remove_dir_all(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            make_dirs_writable(path);
            match fs::remove_dir_all(path) {
                Ok(()) => Ok(()),
                Err(e2) if e2.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e2) => Err(e2),
            }
        }
        Err(e) => Err(e),
    }
}

pub fn cleanup(data: &Path, job: u64) -> Result<()> {
    for path in scratch(data, job) {
        remove_dir_all_writable(&path)?;
    }
    Ok(())
}

fn systemctl_command(mode: TrustMode) -> Command {
    let mut cmd = Command::new("/usr/bin/systemctl");
    if mode == TrustMode::User {
        cmd.arg("--user");
    }
    cmd
}

pub fn launch(job: u64) -> Result<()> {
    success(systemctl_command(TrustMode::current()).args(["start", "--wait", &unit(job)]))
}

pub fn stop(job: u64) -> Result<()> {
    success(systemctl_command(TrustMode::current()).args(["stop", &unit(job)]))
}

pub fn require_idle(job: u64) -> Result<()> {
    let response = systemctl_command(TrustMode::current())
        .args(["show", "--all", "--property=ActiveState,Job", &unit(job)])
        .output()?;
    let status = std::str::from_utf8(&response.stdout)?;
    ensure!(
        response.status.success()
            && status.lines().any(|line| line == "ActiveState=inactive")
            && status.lines().any(|line| matches!(line, "Job=" | "Job=0")),
        "cannot confirm worker {} is idle",
        unit(job)
    );
    Ok(())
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

    #[test]
    fn step_env_forwards_local_ci_user_mode_only_when_present() {
        let paths = SandboxPaths::canonical();
        let rev = Revision {
            repo: "demo".into(),
            scope: Scope::Landed,
            git_ref: crate::config::MAIN.into(),
            sha: "a".repeat(40),
            tree: "b".repeat(40),
            prior_sha: "c".repeat(40),
            policy_sha256: "d".repeat(64),
        };
        let extra = BTreeMap::new();

        let empty_inherited = BTreeMap::new();
        let env_absent = step_env(&paths, &rev, 4, &empty_inherited, true, false, &extra);
        assert!(
            !env_absent.contains_key("LOCAL_CI_USER_MODE"),
            "LOCAL_CI_USER_MODE must be omitted when not inherited"
        );

        let mut empty_val = BTreeMap::new();
        empty_val.insert("LOCAL_CI_USER_MODE".into(), OsString::new());
        let env_empty = step_env(&paths, &rev, 4, &empty_val, true, false, &extra);
        assert!(
            !env_empty.contains_key("LOCAL_CI_USER_MODE"),
            "empty LOCAL_CI_USER_MODE must not be forwarded"
        );

        let mut user_inherited = BTreeMap::new();
        user_inherited.insert("LOCAL_CI_USER_MODE".into(), OsString::from("1"));
        let env_present = step_env(&paths, &rev, 4, &user_inherited, true, false, &extra);
        assert_eq!(
            env_present
                .get("LOCAL_CI_USER_MODE")
                .map(OsString::as_os_str),
            Some(std::ffi::OsStr::new("1"))
        );

        let legacy_dir = concat!("SC", "CACHE_DIR");
        let legacy_uds = concat!("SC", "CACHE_SERVER_UDS");
        let legacy_direct = concat!("SC", "CACHE_DIRECT");
        let mut with_legacy_cache = BTreeMap::new();
        with_legacy_cache.insert(legacy_dir.into(), OsString::from("/var/cache/legacy"));
        with_legacy_cache.insert(legacy_uds.into(), OsString::from("/tmp/legacy.sock"));
        let env_clean = step_env(&paths, &rev, 4, &with_legacy_cache, true, false, &extra);
        assert!(!env_clean.contains_key(legacy_dir));
        assert!(!env_clean.contains_key(legacy_uds));
        assert!(!env_clean.contains_key(legacy_direct));
        assert!(!env_clean.contains_key("RUSTC_WRAPPER"));

        let mut with_plane = BTreeMap::new();
        with_plane.insert("LOCAL_CI_PLANE".into(), "1".into());
        let env_plane = step_env(&paths, &rev, 4, &empty_inherited, true, false, &with_plane);
        assert_eq!(
            env_plane.get("LOCAL_CI_PLANE").map(OsString::as_os_str),
            Some(std::ffi::OsStr::new("1"))
        );
    }

    #[test]
    fn wave_step_env_sets_plane_repo_diff_base_and_preserves_full_gate() {
        let layout = RuntimeLayout {
            mode: TrustMode::User,
            data: PathBuf::from("/tmp/data"),
            etc: PathBuf::from("/tmp/etc"),
            socket: PathBuf::from("/tmp/sock"),
            bin: PathBuf::from("/tmp/local-ci"),
        };
        let paths = SandboxPaths::canonical();
        let rev = Revision {
            repo: "personal--lifeos-blood".into(),
            scope: Scope::Landed,
            git_ref: "refs/heads/main".into(),
            sha: "b".repeat(40),
            tree: "c".repeat(40),
            prior_sha: "a".repeat(40),
            policy_sha256: "d".repeat(64),
        };
        let make_req = |prior_passed: bool| Request {
            job_id: 7,
            preparing: true,
            identity: crate::receipt::Identity {
                revision: rev.clone(),
                run_id: 1,
                attempt: 1,
            },
            target: PathBuf::from("/tmp/target"),
            steps: vec![vec!["./checks/runner/verify".into()]],
            prior: PriorSeal {
                passed: prior_passed,
                ..PriorSeal::default()
            },
            pnpm: false,
            incremental: false,
            network_fetch: None,
            verification: None,
            env: BTreeMap::new(),
            artifacts: None,
        };

        let inherited = BTreeMap::new();
        let targeted = wave_step_env(&layout, &paths, &make_req(true), 4, &inherited);
        assert_eq!(
            targeted.get("LOCAL_CI_PLANE").map(OsString::as_os_str),
            Some(std::ffi::OsStr::new("1"))
        );
        assert_eq!(
            targeted.get("LOCAL_CI_REPO").map(OsString::as_os_str),
            Some(std::ffi::OsStr::new("personal--lifeos-blood"))
        );
        assert_eq!(
            targeted.get("LOCAL_CI_DIFF_BASE").map(OsString::as_os_str),
            Some(std::ffi::OsStr::new(&rev.prior_sha))
        );
        assert_eq!(
            targeted.get("LOCAL_CI_BUILD_SHA").map(OsString::as_os_str),
            Some(std::ffi::OsStr::new(&rev.sha))
        );
        assert_eq!(
            targeted.get("LOCAL_CI_USER_MODE").map(OsString::as_os_str),
            Some(std::ffi::OsStr::new("1"))
        );
        assert!(
            !targeted.contains_key("LOCAL_CI_FULL_GATE"),
            "LOCAL_CI_FULL_GATE must be absent when prior passed"
        );

        let full = wave_step_env(&layout, &paths, &make_req(false), 4, &inherited);
        assert_eq!(
            full.get("LOCAL_CI_FULL_GATE").map(OsString::as_os_str),
            Some(std::ffi::OsStr::new("1"))
        );
        assert_eq!(
            full.get("LOCAL_CI_REPO").map(OsString::as_os_str),
            Some(std::ffi::OsStr::new("personal--lifeos-blood"))
        );
    }

    #[test]
    fn cleanup_removes_read_only_nested_directories_in_rootless_mode() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let data = dir.path();
        let sealed = data.join("jobs/42/out/tmp/nested/sealed");
        fs::create_dir_all(&sealed)?;
        fs::write(sealed.join("artifact.txt"), b"sealed")?;
        fs::set_permissions(
            sealed.join("artifact.txt"),
            fs::Permissions::from_mode(0o444),
        )?;
        fs::set_permissions(&sealed, fs::Permissions::from_mode(0o555))?;
        cleanup(data, 42)?;
        assert!(!data.join("jobs/42/out").exists());
        Ok(())
    }

    #[test]
    fn parse_and_read_nested_cgroup_v2_memory_peak() -> Result<()> {
        assert_eq!(
            parse_proc_cgroup_v2_path(
                "0::/user.slice/user-1000.slice/user@1000.service/local.slice/local-ci.slice/local-ci-land.slice/local-ci-wave-7-0-1.scope\n"
            ),
            Some(
                "/user.slice/user-1000.slice/user@1000.service/local.slice/local-ci.slice/local-ci-land.slice/local-ci-wave-7-0-1.scope"
                    .to_owned()
            )
        );
        assert_eq!(parse_proc_cgroup_v2_path("1:name=systemd:/foo\n"), None);
        assert_eq!(parse_proc_cgroup_v2_path("0::\n"), None);

        let dir = tempfile::tempdir()?;
        let cg_root = dir.path().join("cgroup");
        let nested = cg_root.join(
            "user.slice/user-1000.slice/user@1000.service/local.slice/local-ci.slice/local-ci-land.slice/local-ci-wave-7-0-1.scope",
        );
        fs::create_dir_all(&nested)?;
        fs::write(nested.join("memory.peak"), b"16777216\n")?;

        let proc_cg = dir.path().join("proc-cgroup");
        fs::write(
            &proc_cg,
            "0::/user.slice/user-1000.slice/user@1000.service/local.slice/local-ci.slice/local-ci-land.slice/local-ci-wave-7-0-1.scope\n",
        )?;
        assert_eq!(
            read_cgroup_memory_peak_from(&proc_cg, &cg_root),
            Some(16_777_216)
        );

        fs::write(&proc_cg, "0::/\n")?;
        assert_eq!(read_cgroup_memory_peak_from(&proc_cg, &cg_root), None);
        Ok(())
    }
}
