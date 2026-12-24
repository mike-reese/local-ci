use crate::config::{Repo, MAIN};
use crate::receipt::lower_hex;
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub(crate) fn git_command(path: &Path) -> Command {
    let mut cmd = Command::new("/usr/bin/git");
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_ALLOW_PROTOCOL", "file")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "gc.auto=0",
            "-C",
        ])
        .arg(path);
    cmd
}

pub fn checked(cmd: &mut Command) -> Result<String> {
    let out = cmd
        .output()
        .with_context(|| format!("starting {:?}", cmd.get_program()))?;
    ensure!(
        out.status.success(),
        "{:?} exited {}. {}",
        cmd.get_program(),
        out.status,
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(String::from_utf8(out.stdout)?.trim_end().to_owned())
}

pub fn git(path: &Path, args: &[&str]) -> Result<String> {
    checked(git_command(path).args(args))
}

pub fn git_bytes(path: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let mut cmd = git_command(path);
    cmd.args(args);
    let out = cmd
        .output()
        .with_context(|| format!("starting {:?}", cmd.get_program()))?;
    ensure!(
        out.status.success(),
        "{:?} exited {}. {}",
        cmd.get_program(),
        out.status,
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(out.stdout)
}

pub fn rev(path: &Path, reference: &str) -> Result<String> {
    let sha = git(
        path,
        &[
            "rev-parse",
            "--verify",
            "--end-of-options",
            &format!("{reference}^{{commit}}"),
        ],
    )?;
    ensure!(lower_hex(&sha, 40), "expected a SHA-1 Git repository");
    Ok(sha)
}

pub fn commit_message(path: &Path, sha: &str) -> Result<String> {
    git(path, &["log", "-1", "--format=%B", "--end-of-options", sha])
}

/// Resolve the Git common directory for a checkout or worktree by inspecting `.git` directly.
pub(crate) fn resolve_git_common_dir(repo_path: &Path) -> Result<PathBuf> {
    let dot_git = repo_path.join(".git");
    let git_dir = if dot_git.is_dir() {
        dot_git
    } else if dot_git.is_file() {
        let raw = fs::read_to_string(&dot_git)?;
        let target = raw
            .trim()
            .strip_prefix("gitdir:")
            .context("invalid .git file")?
            .trim();
        let p = Path::new(target);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            repo_path.join(p)
        }
    } else {
        repo_path.to_path_buf()
    };
    let commondir_file = git_dir.join("commondir");
    if commondir_file.is_file() {
        let rel = fs::read_to_string(&commondir_file)?;
        let rel = rel.trim();
        let p = Path::new(rel);
        Ok(if p.is_absolute() {
            p.to_path_buf()
        } else {
            git_dir.join(p)
        })
    } else {
        Ok(git_dir)
    }
}

fn read_git_ref_from_files(git_common: &Path, git_ref: &str, depth: u8) -> Result<String> {
    ensure!(depth < 8, "symref loop while reading {git_ref}");
    let loose = git_common.join(git_ref);
    if loose.is_file() {
        let content =
            fs::read_to_string(&loose).with_context(|| format!("reading {}", loose.display()))?;
        let trimmed = content.trim();
        if let Some(target) = trimmed.strip_prefix("ref:") {
            return read_git_ref_from_files(git_common, target.trim(), depth + 1);
        }
        ensure!(
            lower_hex(trimmed, 40),
            "invalid SHA in loose ref {}",
            loose.display()
        );
        return Ok(trimmed.to_owned());
    }
    let packed = git_common.join("packed-refs");
    if packed.is_file() {
        let content =
            fs::read_to_string(&packed).with_context(|| format!("reading {}", packed.display()))?;
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('^') {
                continue;
            }
            if let Some((sha, name)) = line.split_once(' ') {
                if name == git_ref {
                    ensure!(
                        lower_hex(sha, 40),
                        "invalid SHA for {git_ref} in {}",
                        packed.display()
                    );
                    return Ok(sha.to_owned());
                }
            }
        }
    }
    anyhow::bail!("ref {git_ref} not found in loose refs or packed-refs")
}

/// Directly read `refs/heads/main` from `.git/refs/heads/main` or `.git/packed-refs`.
pub fn read_git_ref_main(repo_path: &Path) -> Result<String> {
    let common = resolve_git_common_dir(repo_path)?;
    read_git_ref_from_files(&common, MAIN, 0)
}

/// Opt-in online divergence probe using `git ls-remote <remote> refs/heads/main`.
/// Catches detached `HEAD:main` pushes and out-of-band remote advances that bypassed local `refs/heads/main`.
pub fn probe_remote(repo_path: &Path, remote: &str) -> Result<(Value, bool)> {
    crate::config::slug(remote)?;
    let canonical = repo_path
        .canonicalize()
        .with_context(|| format!("resolving repo path {}", repo_path.display()))?;
    let local_sha = read_git_ref_main(&canonical).or_else(|_| rev(&canonical, MAIN))?;
    let out = checked(
        Command::new("/usr/bin/git")
            .env("GIT_TERMINAL_PROMPT", "0")
            .arg("-C")
            .arg(&canonical)
            .args(["ls-remote", "--exit-code", "--refs", remote, MAIN]),
    )
    .with_context(|| format!("probing {remote} {MAIN} via git ls-remote"))?;
    let (remote_sha, reference) = out
        .lines()
        .next()
        .and_then(|line| line.split_once('\t'))
        .context("missing remote refs/heads/main in ls-remote output")?;
    ensure!(
        reference == MAIN && lower_hex(remote_sha, 40),
        "invalid remote main entry in ls-remote output"
    );
    let remote_in_local_odb =
        git(&canonical, &["cat-file", "-t", remote_sha]).is_ok_and(|t| t == "commit");
    let (state, bypass_detected, reason) = if local_sha == remote_sha {
        ("equal", false, None)
    } else if remote_in_local_odb
        && git(
            &canonical,
            &["merge-base", "--is-ancestor", remote_sha, &local_sha],
        )
        .is_ok()
    {
        ("local_ahead", false, None)
    } else if remote_in_local_odb
        && git(
            &canonical,
            &["merge-base", "--is-ancestor", &local_sha, remote_sha],
        )
        .is_ok()
    {
        (
            "remote_ahead",
            true,
            Some("remote refs/heads/main is ahead of local refs/heads/main (detached HEAD:main push or unpulled remote advance)"),
        )
    } else if !remote_in_local_odb {
        (
            "remote_ahead_unfetched",
            true,
            Some("remote refs/heads/main points to a commit absent from local object store"),
        )
    } else {
        (
            "diverged",
            true,
            Some("remote refs/heads/main diverged from local refs/heads/main"),
        )
    };
    let report = json!({
        "ok": !bypass_detected,
        "repo": canonical,
        "remote": remote,
        "git_ref": MAIN,
        "local_sha": local_sha,
        "remote_sha": remote_sha,
        "state": state,
        "remote_commit_in_local_odb": remote_in_local_odb,
        "bypass_detected": bypass_detected,
        "reason": reason,
    });
    Ok((report, !bypass_detected))
}

pub fn head_ref(path: &Path) -> Result<String> {
    git(path, &["symbolic-ref", "HEAD"])
}

pub fn check_ref(reference: &str) -> Result<()> {
    ensure!(
        reference.starts_with("refs/heads/"),
        "expected a full head ref"
    );
    git(Path::new("/"), &["check-ref-format", reference])?;
    Ok(())
}

pub fn mirror_path(data: &Path, repo: &str) -> PathBuf {
    data.join("mirrors").join(format!("{repo}.git"))
}

fn needs_uid_switch(owner: Option<u32>) -> Option<u32> {
    owner.filter(|&uid| uid != rustix::process::geteuid().as_raw())
}

pub fn source_tip(repo: &Repo, reference: &str, owner: Option<u32>) -> Result<String> {
    use std::os::unix::process::CommandExt;
    let mut c = git_command(&repo.path);
    if let Some(uid) = needs_uid_switch(owner) {
        c.gid(uid).uid(uid);
    }
    let sha = checked(c.args(["rev-parse", "--verify", "--end-of-options", reference]))?;
    ensure!(lower_hex(&sha, 40), "invalid source commit");
    Ok(sha)
}

fn fetch_refs(path: &Path, source: &Repo, owner: Option<u32>, refs: &[&str]) -> Result<()> {
    let mut fetch = git_command(path);
    fetch.args([
        "-c",
        "fetch.fsckObjects=true",
        "fetch",
        "--atomic",
        "--no-auto-maintenance",
        "--no-tags",
        "--prune",
    ]);
    if let Some(uid) = needs_uid_switch(owner) {
        fetch.arg(format!("--upload-pack=/usr/bin/setpriv --reuid={uid} --regid={uid} --clear-groups /usr/bin/git-upload-pack"));
    }
    let url = format!(
        "file://{}",
        source.path.to_str().context("non-UTF8 repository")?
    );
    checked(fetch.args(["--", &url]).args(refs))?;
    Ok(())
}

pub fn fetch_candidate(
    path: &Path,
    source: &Repo,
    owner: Option<u32>,
    pin: &str,
    sha: &str,
    base: &str,
) -> Result<String> {
    let name = pin
        .strip_prefix("refs/land-queue/candidates/")
        .context("expected a queue candidate ref")?;
    ensure!(
        !name.is_empty()
            && name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c)),
        "invalid candidate name"
    );
    git(Path::new("/"), &["check-ref-format", pin])?;
    ensure!(
        source_tip(source, pin, owner)? == sha,
        "candidate ref changed"
    );
    let held = format!("refs/local-ci/prepared/{sha}");
    fetch_refs(path, source, owner, &[pin])?;
    ensure!(
        git(path, &["rev-parse", "--verify", "FETCH_HEAD"])? == sha
            && rev(path, sha)? == sha
            && source_tip(source, pin, owner)? == sha,
        "candidate ref changed or does not name a commit"
    );
    git(path, &["merge-base", "--is-ancestor", base, sha])
        .context("candidate does not descend from base")?;
    git(path, &["update-ref", &held, sha])?;
    git(path, &["rev-parse", &format!("{sha}^{{tree}}")])
}

pub fn mirror(path: &Path, source: &Repo, owner: Option<u32>) -> Result<String> {
    let parent = path.parent().context("mirror directory")?;
    fs::create_dir_all(parent)?;
    if !path.try_exists()? {
        let tmp = tempfile::tempdir_in(parent)?;
        git(tmp.path(), &["init", "--bare", "--initial-branch=main"])?;
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755))?;
        fs::rename(tmp.path(), path)?;
    }
    ensure!(
        path.symlink_metadata()?.is_dir()
            && git(path, &["rev-parse", "--is-bare-repository"])? == "true",
        "expected a bare mirror"
    );
    fetch_refs(
        path,
        source,
        owner,
        &[
            "+refs/heads/*:refs/incoming/heads/*",
            "+refs/tags/*:refs/incoming/tags/*",
        ],
    )?;
    let main = rev(path, "refs/incoming/heads/main")?;
    ensure!(
        main == source_tip(source, MAIN, owner)?,
        "source changed during sync"
    );
    let refs = git(
        path,
        &[
            "for-each-ref",
            "--format=%(refname) %(objectname)",
            "refs/incoming/",
            "refs/heads/",
            "refs/tags/",
        ],
    )?;
    let mut changes = String::new();
    let mut live = std::collections::BTreeMap::new();
    let mut incoming = std::collections::BTreeMap::new();
    for line in refs.lines() {
        let (name, sha) = line.split_once(' ').context("invalid Git ref")?;
        if let Some(rest) = name.strip_prefix("refs/incoming/") {
            incoming.insert(format!("refs/{rest}"), sha);
        } else {
            live.insert(name.to_owned(), sha);
        }
    }
    if let Some(old) = live.get(MAIN) {
        git(path, &["merge-base", "--is-ancestor", old, &main])
            .context("divergent main, mirror preserved")?;
    }
    for (name, sha) in &incoming {
        if live.get(name) != Some(sha) {
            changes.push_str(&format!("update {name} {sha}\n"));
        }
    }
    for (name, sha) in live {
        if !incoming.contains_key(&name) {
            changes.push_str(&format!("delete {name} {sha}\n"));
        }
    }
    if !changes.is_empty() {
        let mut child = git_command(path)
            .args(["update-ref", "--stdin"])
            .stdin(Stdio::piped())
            .spawn()?;
        child.stdin.take().unwrap().write_all(changes.as_bytes())?;
        ensure!(child.wait()?.success(), "mirror ref transaction failed");
    }
    Ok(main)
}

pub fn checkout(mirror: &Path, src: &Path, sha: &str) -> Result<()> {
    checked(
        git_command(Path::new("/"))
            .args(["clone", "--no-local", "--no-checkout", "--"])
            .arg(mirror)
            .arg(src),
    )?;
    if rev(src, sha).is_err() {
        let pin = format!("refs/local-ci/prepared/{sha}");
        git(
            src,
            &[
                "fetch",
                "--no-tags",
                "--no-auto-maintenance",
                "origin",
                &pin,
            ],
        )?;
        ensure!(rev(src, "FETCH_HEAD")? == sha, "wrong prepared checkout");
    }
    git(src, &["checkout", "--detach", sha])?;
    ensure!(
        rev(src, "HEAD")? == sha && git(src, &["status", "--porcelain", "--ignored"])?.is_empty(),
        "checkout is not clean"
    );
    Ok(())
}

pub fn verify(mirror: &Path) -> Result<String> {
    git(mirror, &["fsck", "--full", "--strict"])?;
    rev(mirror, MAIN)
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
pub enum Action {
    Mirror,
    Verify,
    Bundle,
    Restore,
    Divergence,
    PushRemote,
}

#[derive(clap::Args)]
pub struct Vcs {
    #[arg(value_enum)]
    pub action: Action,
    #[arg(long, default_value = ".")]
    pub repo: String,
    #[arg(long)]
    pub output: Option<PathBuf>,
    #[arg(long)]
    pub bundle: Option<PathBuf>,
    #[arg(long, default_value = "origin")]
    pub remote: String,
    #[arg(long)]
    pub online: bool,
    #[arg(long)]
    pub dry_run: bool,
}

pub fn bundle(mirror: &Path, path: &Path) -> Result<()> {
    checked(
        git_command(mirror)
            .args(["bundle", "create"])
            .arg(path)
            .args(["HEAD", "--branches", "--tags"]),
    )?;
    checked(git_command(mirror).args(["bundle", "verify"]).arg(path))?;
    Ok(())
}

pub fn restore(src: &Path, dest: &Path) -> Result<String> {
    ensure!(!dest.try_exists()?, "restore requires a new destination");
    let target = std::env::current_dir()?.join(dest);
    let tmp = tempfile::tempdir_in(target.parent().context("restore parent")?)?;
    checked(
        git_command(Path::new("/"))
            .args(["clone", "--no-local", "--bare", "--"])
            .arg(src.canonicalize()?)
            .arg(tmp.path()),
    )?;
    let sha = verify(tmp.path())?;
    fs::rename(tmp.path(), target)?;
    Ok(sha)
}

pub fn run(client: &crate::ipc::Client, v: &Vcs, name: &str, repo: &Repo) -> Result<Value> {
    use crate::ipc::Message;
    ensure!(
        !v.dry_run || !matches!(v.action, Action::Mirror | Action::Bundle | Action::Restore),
        "--dry-run is unsupported for this VCS action"
    );
    match v.action {
        Action::Mirror => client.call(Message::Mirror { repo: name.into() }),
        Action::Verify => client.call(Message::Verify { repo: name.into() }),
        Action::Bundle | Action::Restore => {
            let dest =
                std::env::current_dir()?.join(v.output.as_ref().context("provide --output")?);
            let tmp = tempfile::tempdir_in(dest.parent().context("output parent")?)?;
            let path = tmp.path().join("backup.bundle");
            if let Some(src) = &v.bundle {
                ensure!(
                    matches!(v.action, Action::Restore),
                    "--bundle is a restore input"
                );
                return Ok(json!({"sha":restore(src,&dest)?,"restored":dest}));
            }
            client.bundle(name, &path)?;
            if matches!(v.action, Action::Bundle) {
                fs::hard_link(&path, &dest)?;
                Ok(json!({"bundle":dest}))
            } else {
                Ok(json!({"sha":restore(&path,&dest)?,"restored":dest}))
            }
        }
        Action::Divergence | Action::PushRemote => {
            let snapshot = client.call(Message::Verify { repo: name.into() })?;
            let tip = snapshot["sha"].as_str().context("missing mirror tip")?;
            crate::config::slug(&v.remote)?;
            let push = matches!(v.action, Action::PushRemote);
            let remote = if v.online || push {
                let out = checked(
                    Command::new("/usr/bin/git")
                        .arg("-C")
                        .arg(&repo.path)
                        .args(["ls-remote", "--exit-code", "--refs", &v.remote, MAIN]),
                )?;
                let (sha, reference) = out.split_once('\t').context("missing remote ref")?;
                ensure!(
                    reference == MAIN && lower_hex(sha, 40),
                    "invalid remote main"
                );
                sha.to_owned()
            } else {
                rev(&repo.path, &format!("refs/remotes/{}/main", v.remote))?
            };
            let state = if tip == remote {
                "equal"
            } else if git(&repo.path, &["merge-base", "--is-ancestor", &remote, tip]).is_ok() {
                "ahead"
            } else if git(&repo.path, &["merge-base", "--is-ancestor", tip, &remote]).is_ok() {
                "behind"
            } else {
                "diverged"
            };
            if push {
                ensure!(
                    rev(&repo.path, MAIN)? == tip && matches!(state, "equal" | "ahead"),
                    "refusing stale or divergent push"
                );
                if !v.dry_run && state == "ahead" {
                    checked(
                        Command::new("/usr/bin/git")
                            .arg("-C")
                            .arg(&repo.path)
                            .args(["push", "--porcelain", &v.remote, &format!("{tip}:{MAIN}")]),
                    )?;
                }
            }
            Ok(
                json!({"state":state,"sha":tip,"remote_sha":remote,"online":v.online||push,"dry_run":v.dry_run}),
            )
        }
    }
}

/// Read policy material from the exact commit without following checkout links.
pub fn verification_files(
    repo: &Path,
    sha: &str,
    owner: Option<u32>,
) -> Result<Vec<(String, String)>> {
    use sha2::{Digest, Sha256};
    use std::os::unix::process::CommandExt;
    ensure!(lower_hex(sha, 40), "invalid policy revision");
    let command = || {
        let mut cmd = git_command(repo);
        if let Some(uid) = needs_uid_switch(owner) {
            cmd.gid(uid).uid(uid);
        }
        cmd
    };
    let entries =
        checked(command().args(["ls-tree", "-z", sha, "--", "ci-graph.toml", "local-ci.toml"]))?;
    let mut files = vec![];
    for entry in entries.split_terminator('\0') {
        let (header, name) = entry.split_once('\t').context("invalid policy entry")?;
        let fields: Vec<_> = header.split_whitespace().collect();
        ensure!(
            matches!(name, "ci-graph.toml" | "local-ci.toml")
                && fields.len() == 3
                && matches!(fields[0], "100644" | "100755")
                && fields[1] == "blob"
                && lower_hex(fields[2], 40),
            "invalid committed policy file"
        );
        let mut blob = command()
            .args(["cat-file", "blob", fields[2]])
            .stdout(Stdio::piped())
            .spawn()?;
        let mut hash = Sha256::new();
        let read = std::io::copy(&mut blob.stdout.take().unwrap(), &mut hash);
        let status = blob.wait()?;
        read?;
        ensure!(
            status.success(),
            "cannot read committed verification policy"
        );
        files.push((name.to_owned(), hex::encode(hash.finalize())));
    }
    Ok(files)
}
