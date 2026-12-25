use crate::config::{PublishConfig, Repo, RuntimeLayout, DATA, MAIN};
use crate::engine::{Proof, Selector, State};
use crate::ipc::Client;
use crate::receipt::{Scope, Verdict};
use crate::vcs;
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

#[derive(clap::Args)]
pub struct Deploy {
    #[command(flatten)]
    pub target: crate::Target,
    #[arg(long, conflicts_with = "production")]
    pub preview: bool,
    #[arg(long)]
    pub production: bool,
    #[arg(long)]
    pub pr_number: Option<std::num::NonZeroU64>,
    #[arg(long)]
    pub pr_title: Option<String>,
    #[arg(long)]
    pub dry_run: bool,
}

pub fn publish_command(
    cfg: &PublishConfig,
    scope: Scope,
    sealed_dir: &Path,
    number: Option<std::num::NonZeroU64>,
    title: Option<&str>,
) -> Result<Vec<String>> {
    let (template, pr_num_str, pr_title_str) = if scope == Scope::Review {
        let num = number.context("preview requires --pr-number")?;
        (
            &cfg.preview_cmd,
            num.to_string(),
            title.unwrap_or("Preview").to_owned(),
        )
    } else {
        ensure!(
            number.is_none() && title.is_none(),
            "production does not take preview metadata"
        );
        (&cfg.production_cmd, String::new(), String::new())
    };
    ensure!(
        template.first().is_some_and(|s| !s.is_empty()),
        "missing publish command for scope"
    );
    let sealed = sealed_dir.to_string_lossy();
    Ok(template
        .iter()
        .map(|arg| {
            arg.replace("{sealed_dir}", &sealed)
                .replace("{pr_number}", &pr_num_str)
                .replace("{pr_title}", &pr_title_str)
        })
        .collect())
}

pub(crate) fn load_env_file(path: &Path) -> Result<BTreeMap<String, String>> {
    let mut file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("missing private deploy env file {}", path.display()))?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file()
            && meta.uid() == rustix::process::geteuid().as_raw()
            && meta.mode() & 0o077 == 0,
        "deploy env file must be private (0600)"
    );
    let mut env = BTreeMap::new();
    for line in std::io::read_to_string(&mut file)?.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = line.split_once('=').context("invalid deploy env entry")?;
        ensure!(
            !k.is_empty()
                && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                && !v.is_empty()
                && env.insert(k.into(), v.into()).is_none(),
            "invalid or duplicate deploy env key"
        );
    }
    Ok(env)
}

pub fn copy_tree(src: &Path, dest: &Path, owner: u32) -> Result<()> {
    ensure!(
        src.symlink_metadata()?.is_dir(),
        "missing output directory {}",
        src.display()
    );
    fs::create_dir_all(dest)?;
    let git_dir = src.join(".git");
    for entry in walkdir::WalkDir::new(src).min_depth(1).follow_links(false) {
        let entry = entry?;
        if entry.path() == git_dir || entry.path().starts_with(&git_dir) {
            continue;
        }
        let target = dest.join(entry.path().strip_prefix(src)?);
        if entry.file_type().is_dir() {
            fs::create_dir(&target)?;
        } else {
            ensure!(entry.file_type().is_file(), "unexpected sealed output type");
            let mut file = File::options()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(entry.path())?;
            let meta = file.metadata()?;
            ensure!(
                meta.uid() == owner && meta.nlink() == 1,
                "untrusted sealed output"
            );
            let mut output = File::create_new(&target)?;
            std::io::copy(&mut file, &mut output)?;
            output.set_permissions(fs::Permissions::from_mode(0o444))?;
            output.sync_all()?;
        }
    }
    for dir in walkdir::WalkDir::new(dest).contents_first(true) {
        let dir = dir?;
        if dir.file_type().is_dir() {
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o555))?;
            File::open(dir.path())?.sync_all()?;
        }
    }
    Ok(())
}

pub fn seal(dir: &Path, builder: u32, cfg: &PublishConfig) -> Result<()> {
    let src = dir.join("src");
    let tmp = tempfile::tempdir_in(dir)?;
    for part in &cfg.dirs {
        copy_tree(&src.join(part), &tmp.path().join(part), builder)?;
    }
    for required in &cfg.required_files {
        ensure!(
            tmp.path().join(required).is_file(),
            "incomplete build output: missing {required}"
        );
    }
    for entry in walkdir::WalkDir::new(tmp.path()).contents_first(true) {
        let entry = entry?;
        if entry.file_type().is_dir() {
            fs::set_permissions(entry.path(), fs::Permissions::from_mode(0o555))?;
        }
    }
    fs::rename(tmp.path(), dir.join("sealed"))?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

pub fn authorize(proof: &Proof, query: &Selector, scope: Scope) -> Result<()> {
    let job = &proof.job;
    let r = &job.identity.revision;
    ensure!(
        job.state == State::Passed
            && r.scope == scope
            && query.repo == r.repo
            && query.scope == scope
            && query.git_ref == r.git_ref
            && query.sha.as_ref() == Some(&r.sha)
            && query
                .prior_sha
                .as_ref()
                .is_none_or(|prior| prior == &r.prior_sha)
            && (scope == Scope::Review || r.git_ref == MAIN)
            && proof
                .receipt
                .as_ref()
                .is_some_and(|receipt| receipt.payload.verdict == Verdict::Passed),
        "deployment requires a passing receipt for this exact scope and revision"
    );
    Ok(())
}

pub fn run(client: &Client, repo: &Repo, query: &Selector, args: &Deploy) -> Result<Value> {
    let publish = repo
        .publish
        .as_ref()
        .context("repository has no [repos.<name>.publish] configuration")?;
    let scope = if args.preview {
        Scope::Review
    } else {
        Scope::Landed
    };
    let current_query = Selector {
        sha: None,
        prior_sha: None,
        ..query.clone()
    };
    let proof = client.lookup(&current_query)?.context("missing CI proof")?;
    authorize(&proof, query, scope)?;
    let job = &proof.job;
    let data = RuntimeLayout::resolve()
        .map(|l| l.data)
        .unwrap_or_else(|_| std::path::PathBuf::from(DATA));
    let sealed = data
        .join("jobs")
        .join(job.job_id.to_string())
        .join("sealed");
    let command = publish_command(
        publish,
        scope,
        &sealed,
        args.pr_number,
        args.pr_title.as_deref(),
    )?;
    let report = json!({
        "scope": scope,
        "sha": query.sha,
        "job_id": job.job_id,
        "command": command,
        "dry_run": args.dry_run
    });
    if args.dry_run {
        return Ok(report);
    }
    let creds = match &publish.env_file {
        Some(path) => load_env_file(path)?,
        None => BTreeMap::new(),
    };
    let main = vcs::rev(&repo.path, MAIN)?;
    ensure!(
        scope == Scope::Review || main == job.identity.revision.sha,
        "production main changed"
    );
    let current = client
        .lookup(&current_query)?
        .context("CI proof unavailable")?;
    authorize(&current, query, scope)?;
    ensure!(
        current.job.job_id == job.job_id && vcs::rev(&repo.path, MAIN)? == main,
        "deployment superseded"
    );
    let (program, cmd_args) = command.split_first().context("empty publish command")?;
    let path = std::env::var_os("PATH").context("PATH missing")?;
    let status = Command::new(program)
        .current_dir(&repo.path)
        .env_clear()
        .env("PATH", &path)
        .env("LOCAL_CI_SEALED_DIR", &sealed)
        .env("LOCAL_CI_SHA", &job.identity.revision.sha)
        .envs(&creds)
        .args(cmd_args)
        .status()?;
    ensure!(status.success(), "{program} exited {status}");
    Ok(report)
}
