use super::*;
use crate::config::{ArtifactSpec, DeployRules, PublishConfig};
use crate::ipc::{self, Client, Message};
use crate::receipt::load_key;
use crate::{execute, Cli};
use anyhow::anyhow;
use clap::Parser;
use ring::signature::Ed25519KeyPair;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::{Command, Stdio};
use tempfile::TempDir;

struct Fixture {
    root: TempDir,
    source: PathBuf,
    data: PathBuf,
    config: PathBuf,
    name: String,
    engine: Arc<Engine>,
    client: Client,
    socket: PathBuf,
    _socket_dir: File,
    thread: Option<std::thread::JoinHandle<()>>,
}

fn owner() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn job_fixture_dir() -> Result<TempDir> {
    let test_binary = std::env::current_exe()?;
    let target = test_binary.parent().context("missing test target")?;
    Ok(tempfile::tempdir_in(target)?)
}

fn key() -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[17; 32]).unwrap()
}

fn app_artifacts() -> ArtifactSpec {
    ArtifactSpec {
        binary: "app".into(),
        web_archive: "web.tar".into(),
        binary_build: vec![
            "cargo".into(),
            "build".into(),
            "--locked".into(),
            "--release".into(),
            "--bin".into(),
            "app".into(),
        ],
        binary_output: Some("release/app".into()),
        version_prefix: Some("app".into()),
        web_build: vec![
            "npm".into(),
            "--prefix".into(),
            "web".into(),
            "run".into(),
            "build".into(),
        ],
        web_dist: "web/dist".into(),
        deploy_state: None,
        rules: DeployRules::default(),
    }
}

fn site_publish() -> PublishConfig {
    PublishConfig {
        dirs: vec!["dist".into(), "migrations".into()],
        required_files: vec!["dist/index.html".into()],
        preview_cmd: vec![
            "publish-tool".into(),
            "preview".into(),
            "--name".into(),
            "pr-{pr_number}".into(),
            "--message".into(),
            "{pr_title}".into(),
            "--dir".into(),
            "{sealed_dir}".into(),
        ],
        production_cmd: vec![
            "publish-tool".into(),
            "deploy".into(),
            "--dir".into(),
            "{sealed_dir}".into(),
        ],
        env_file: None,
    }
}

fn sample_repo(name: &str, repo_path: PathBuf) -> Repo {
    let mut repo = Repo {
        path: repo_path,
        github: Some(format!("acme/{name}")),
        max_bytes: None,
        review: vec![],
        steps: vec![],
        review_steps: vec![],
        workflow: None,
        check: vec!["/usr/bin/test".into(), "-f".into(), "content".into()],
        pnpm: false,
        incremental: false,
        network_fetch: None,
        verification: None,
        env: BTreeMap::new(),
        artifacts: None,
        publish: None,
        on_worktree_create: vec![],
        on_landed: vec![],
        on_deployed: vec![],
        merge: None,
    };
    match name {
        "app" => {
            repo.check = vec![];
            repo.steps = vec![
                vec![
                    "pnpm".into(),
                    "--dir".into(),
                    "web".into(),
                    "install".into(),
                    "--frozen-lockfile".into(),
                    "--offline".into(),
                ],
                vec!["./scripts/checks/run-all.sh".into()],
            ];
            repo.pnpm = true;
            repo.incremental = true;
            repo.artifacts = Some(app_artifacts());
        }
        "web-site" => {
            repo.check = vec![];
            repo.steps = vec![
                vec![
                    "cargo".into(),
                    "fmt".into(),
                    "--all".into(),
                    "--check".into(),
                ],
                vec!["cargo".into(), "test".into(), "--locked".into()],
                vec!["./scripts/build.sh".into(), "--release".into()],
            ];
            repo.review_steps = vec![
                vec![
                    "cargo".into(),
                    "fmt".into(),
                    "--all".into(),
                    "--check".into(),
                ],
                vec!["cargo".into(), "test".into(), "--locked".into()],
                vec!["./scripts/build.sh".into(), "--noindex".into()],
            ];
            repo.publish = Some(site_publish());
        }
        "service" => {
            repo.check = vec![];
            repo.steps = vec![
                vec![
                    "python3".into(),
                    "scripts/check_version.py".into(),
                    "{prior_sha}".into(),
                ],
                vec![
                    "cargo".into(),
                    "test".into(),
                    "--workspace".into(),
                    "--locked".into(),
                ],
            ];
            repo.review_steps = vec![vec![
                "python3".into(),
                "scripts/check_version.py".into(),
                "{prior_sha}".into(),
            ]];
        }
        "cli-tool" => {
            repo.check = vec![];
            repo.steps = vec![
                vec![
                    "cargo".into(),
                    "clippy".into(),
                    "--all-targets".into(),
                    "--locked".into(),
                ],
                vec!["./scripts/check-all.sh".into(), "--full".into()],
                vec![
                    "cargo".into(),
                    "build".into(),
                    "--release".into(),
                    "--locked".into(),
                ],
            ];
            repo.review = vec!["./scripts/check-all.sh".into()];
        }
        _ => {}
    }
    repo
}

fn source(dir: &Path) -> Result<()> {
    fs::create_dir(dir)?;
    vcs::git(dir, &["init", "--initial-branch=main"])?;
    let mut import = Command::new("/usr/bin/git")
        .current_dir(dir)
        .env_clear()
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args(["fast-import", "--quiet"])
        .stdin(Stdio::piped())
        .spawn()?;
    import.stdin.take().unwrap().write_all(b"commit refs/heads/main\nmark :1\ncommitter Fixture <ci@example.invalid> 1000000000 +0000\ndata 4\nbase\nM 100644 inline content\ndata 2\nv1\n\ncommit refs/heads/main\nmark :2\ncommitter Fixture <ci@example.invalid> 1000000001 +0000\ndata 4\ntest\nfrom :1\nM 100644 inline content\ndata 2\nv2\n\ncommit refs/heads/topic\nmark :3\ncommitter Fixture <ci@example.invalid> 1000000002 +0000\ndata 5\ntopic\nfrom :2\n\ncommit refs/heads/next\ncommitter Fixture <ci@example.invalid> 1000000004 +0000\ndata 4\nnext\nfrom :3\n\ncommit refs/heads/diverged\ncommitter Fixture <ci@example.invalid> 1000000003 +0000\ndata 5\nother\nfrom :1\n\ndone\n")?;
    ensure!(import.wait()?.success(), "fixture import failed");
    vcs::git(dir, &["reset", "--hard", "HEAD"])?;
    Ok(())
}

impl Fixture {
    fn new(name: &str) -> Result<Self> {
        let root = job_fixture_dir()?;
        let data = root.path().join("data");
        let repo_path = root.path().join("repo");
        for dir in ["jobs", "cache/targets", "receipts", "mirrors"] {
            fs::create_dir_all(data.join(dir))?;
        }
        source(&repo_path)?;
        for dep_name in [
            "cargo/registry/cache",
            "cargo/registry/index",
            "pnpm/v10/files",
            "pnpm/v10/index",
        ] {
            let store = data.join("cache/dependencies").join(dep_name);
            fs::create_dir_all(&store)?;
            fs::write(store.join("package"), "seed")?;
        }
        let config = root.path().join("repos.toml");
        let mut reg = Registry::default();
        reg.repos
            .insert(name.into(), sample_repo(name, repo_path.clone()));
        fs::write(&config, toml::to_string(&reg)?)?;
        let engine = Arc::new(Engine::open(
            &data,
            Registry::read(&config)?,
            key(),
            None,
            owner(),
            digest(b"engine"),
        )?);
        let fd = File::open(root.path())?;
        let socket = PathBuf::from(format!("/proc/self/fd/{}/ci.sock", fd.as_raw_fd()));
        let listener = UnixListener::bind(&socket)?;
        let server = engine.clone();
        let thread = std::thread::spawn(move || {
            for connection in listener.incoming() {
                let stream = connection.unwrap();
                if ipc::serve(stream, owner(), &server).is_err() {
                    break;
                }
            }
        });
        Ok(Self {
            root,
            source: repo_path,
            data,
            config,
            name: name.into(),
            engine,
            client: Client::fixture(socket.clone()),
            socket,
            _socket_dir: fd,
            thread: Some(thread),
        })
    }

    fn cli(&self, args: &[&str]) -> Result<(Value, bool)> {
        let cli = Cli::try_parse_from(
            [
                "ci-guard",
                "--config",
                self.config.to_str().unwrap(),
                "--state-dir",
                self.root.path().to_str().unwrap(),
                "--json",
            ]
            .into_iter()
            .chain(args.iter().copied()),
        )?;
        execute(cli, &self.client)
    }

    fn query(&self, branch: &str) -> Result<Selector> {
        let git_ref = format!("refs/heads/{branch}");
        let sha = vcs::rev(&self.source, &git_ref)?;
        Ok(Selector {
            repo: self.name.clone(),
            scope: if git_ref == MAIN {
                Scope::Landed
            } else {
                Scope::Review
            },
            git_ref,
            sha: Some(sha),
            prior_sha: None,
        })
    }

    fn status(&self) -> Result<Value> {
        self.client.call(Message::Status {
            repo: self.name.clone(),
        })
    }

    fn publish(&self, engine: &Engine, query: &Selector, bootstrap: bool) -> Result<Value> {
        let after = query.sha.clone().unwrap();
        let before = match &query.prior_sha {
            Some(sha) => sha.clone(),
            None => vcs::rev(&self.source, &format!("{after}^1"))?,
        };
        let op = if bootstrap {
            "bootstrap_main"
        } else {
            "record_landing"
        };
        let request = json!({"op":op,"repo":query.repo,"before":before,"after":after});
        let (ack, _) = ipc::dispatch(engine, 0, owner(), serde_json::from_value(request)?)?;
        assert_eq!(ack["repo"], query.repo);
        assert_eq!(ack["before"], before);
        assert_eq!(ack["after"], after);
        assert!(ack["job_id"].as_u64().unwrap() > 0);
        Ok(ack)
    }

    fn bootstrap(&self) -> Result<()> {
        self.publish(&self.engine, &self.query("main")?, true)?;
        Ok(())
    }

    fn advance(&self) -> Result<()> {
        self.publish(&self.engine, &self.query("main")?, false)?;
        Ok(())
    }

    fn claim(&self, branch: &str) -> Result<Job> {
        if branch == "main" {
            self.bootstrap()?;
        }
        self.client.submit(self.query(branch)?, false)?;
        self.engine.claim(&self.name)?.context("missing queued job")
    }

    fn reopen(&self) -> Result<Engine> {
        Engine::open(
            &self.data,
            Registry::read(&self.config)?,
            key(),
            None,
            owner(),
            digest(b"engine"),
        )
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Ok(stream) = UnixStream::connect(&self.socket) {
            drop(stream);
        }
        self.thread.take().unwrap().join().unwrap();
        for entry in walkdir::WalkDir::new(self.data.join("jobs"))
            .into_iter()
            .flatten()
        {
            if entry.file_type().is_dir() {
                fs::set_permissions(entry.path(), fs::Permissions::from_mode(0o700)).unwrap();
            }
        }
    }
}

#[test]
fn offline_scratch_run_mirror_bundle_restore_and_exact_bytes() -> Result<()> {
    let f = Fixture::new("example")?;
    let (missing, ok) = f.cli(&["status", "--repo", "example"])?;
    assert!(!ok);
    assert_eq!(missing["state"], "no_runs");
    f.bootstrap()?;
    let (accepted, ok) = f.cli(&["run", "--repo", "example", "--no-wait"])?;
    assert!(ok);
    let query = f.query("main")?;
    let same = f.client.submit(query.clone(), false)?;
    assert_eq!(accepted["job"]["job_id"], same.job_id);
    assert_eq!(f.status()?["state"], "queued");
    let job = f.engine.claim(&f.name)?.unwrap();
    assert_eq!(f.status()?["state"], "running");
    f.engine.run_job(&job, |job_id| {
        let dir = f.data.join("jobs").join(job_id.to_string());
        let req: runner::Request = read_json(&dir.join("request.json"))?;
        runner::execute(&dir, &req, 1)?;
        assert_eq!(fs::read(dir.join("src/content"))?, b"v2");
        fs::write(req.target.join("measured"), vec![0u8; 16384])?;
        Ok(())
    })?;
    assert!(!f.data.join("jobs/1/src").exists() && !f.data.join("jobs/1/out").exists());
    let status = f.status()?;
    assert_eq!(
        status["target_bytes"],
        gc::measure(&gc::root(&f.data, "example"))?
    );
    assert_eq!(status.as_object().unwrap().len(), 8);
    assert_eq!(status["state"], "passed");
    assert_eq!(status["ok"], true);
    assert_eq!(status["attempt"], 1);
    assert_eq!(status["run_id"], 1);
    assert_eq!(status["sha"], query.sha.as_ref().unwrap().as_str());
    let (passed, ok) = f.cli(&["status", "--repo", "example"])?;
    assert!(ok && passed["receipt"]["signature"].as_str().unwrap().len() == 128);
    let restored = f.root.path().join("restored.git");
    let backup = f.root.path().join("example.bundle");
    for action in ["mirror", "verify"] {
        assert_eq!(
            f.cli(&["vcs", action, "--repo", "example"])?.0["sha"],
            status["sha"]
        );
    }
    f.cli(&[
        "vcs",
        "bundle",
        "--repo",
        "example",
        "--output",
        backup.to_str().unwrap(),
    ])?;
    f.cli(&[
        "vcs",
        "restore",
        "--repo",
        "example",
        "--bundle",
        backup.to_str().unwrap(),
        "--output",
        restored.to_str().unwrap(),
    ])?;
    assert_eq!(vcs::verify(&restored)?, query.sha.unwrap());
    assert_eq!(vcs::rev(&restored, "topic")?, vcs::rev(&f.source, "topic")?);
    Ok(())
}

#[test]
fn peer_credentials_and_unknown_signing_requests_are_rejected() -> Result<()> {
    let f = Fixture::new("example")?;
    let (mut client, server) = UnixStream::pair()?;
    writeln!(client, "{}", json!({"op":"mirror","repo":"example"}))?;
    assert!(ipc::serve(server, owner() + 1, &f.engine).is_err());
    drop(client);
    for line in [
        r#"{"op":"sign","payload":{}}"#,
        r#"{"op":"status","repo":"example","state":"passed"}"#,
        r#"{"op":"mirror","repo":"../../outside"}"#,
        r#"{"op":"status","repo":"example"}"#,
    ] {
        let mut stream = UnixStream::connect(&f.socket)?;
        writeln!(stream, "{line}")?;
        let mut text = String::new();
        stream.read_to_string(&mut text)?;
        assert_eq!(text.lines().count(), 1);
        assert!(serde_json::from_str::<Value>(&text)?["error"].is_string());
    }
    let key_path = f.root.path().join("ci-signer.key");
    fs::write(&key_path, "private")?;
    fs::set_permissions(key_path, fs::Permissions::from_mode(0o644))?;
    assert!(load_key(f.root.path()).is_err());
    Ok(())
}

#[test]
fn restart_retry_and_supersession_never_reuse_tree_only_evidence() -> Result<()> {
    let f = Fixture::new("service")?;
    let main = f.query("main")?;
    let mut wrong = main.clone();
    wrong.prior_sha = main.sha.clone();
    assert!(f.client.submit(wrong, false).is_err());
    let first = f.claim("main")?;
    assert_eq!(f.client.submit(main.clone(), false)?.job_id, first.job_id);
    let restart = f.reopen()?;
    assert_eq!(restart.status("service")?["state"], "failed");
    assert_eq!(restart.submit(main.clone(), false)?.state, State::Failed);
    let second = restart.submit(main.clone(), true)?;
    assert_eq!(second.identity.run_id, first.identity.run_id);
    assert_eq!(second.identity.attempt, 2);
    assert_eq!(restart.submit(main.clone(), true)?.job_id, second.job_id);
    let second = restart.claim(&f.name)?.unwrap();
    restart.finish(&second, Ok(None))?;
    let reopened = f.reopen()?;
    assert_eq!(reopened.submit(main.clone(), false)?.state, State::Passed);
    let tip = vcs::rev(&f.source, "topic")?;
    vcs::git(&f.source, &["update-ref", MAIN, &tip])?;
    assert!(reopened.status("service").is_err());
    assert!(reopened.submit(main.clone(), false).is_err());
    f.publish(&reopened, &f.query("main")?, false)?;
    let third = reopened.submit(f.query("main")?, false)?;
    assert_ne!(third.identity.run_id, first.identity.run_id);
    assert_eq!(third.identity.revision.tree, first.identity.revision.tree);
    assert_eq!(reopened.lookup(&main)?.unwrap().job.state, State::Passed);
    let third = reopened.claim(&f.name)?.unwrap();
    reopened.finish(&third, Err(anyhow!("worker crash")))?;
    assert_eq!(reopened.status("service")?["state"], "failed");
    assert_eq!(
        reopened.read_receipt(&third)?.payload.verdict,
        Verdict::Failed
    );
    Ok(())
}

#[test]
fn review_is_separate_and_never_authorizes_production_publish() -> Result<()> {
    let f = Fixture::new("web-site")?;
    let job = f.claim("topic")?;
    complete_publish(&f, &job)?;
    assert!(f.status().is_err());
    let (preview, ok) = f.cli(&[
        "deploy",
        "--repo",
        "web-site",
        "--ref",
        "refs/heads/topic",
        "--preview",
        "--pr-number",
        "7",
        "--dry-run",
    ])?;
    assert!(ok);
    assert_eq!(preview["command"][1], "preview");
    assert_eq!(preview["command"][3], "pr-7");
    assert!(f
        .cli(&[
            "deploy",
            "--repo",
            "web-site",
            "--ref",
            "refs/heads/topic",
            "--dry-run"
        ])
        .is_err());
    let job = f.claim("main")?;
    complete_publish(&f, &job)?;
    let (prod, ok) = f.cli(&["deploy", "--repo", "web-site", "--production", "--dry-run"])?;
    assert!(ok);
    assert_eq!(prod["command"][1], "deploy");
    assert!(f
        .cli(&[
            "deploy",
            "--repo",
            "web-site",
            "--preview",
            "--dry-run",
            "--pr-number",
            "7"
        ])
        .is_err());
    Ok(())
}

fn frame(f: &Fixture, request: &str) -> Result<Value> {
    let mut conn = UnixStream::connect(&f.socket)?;
    writeln!(conn, "{request}")?;
    let mut line = String::new();
    conn.read_to_string(&mut line)?;
    ensure!(
        line.ends_with('\n') && line.lines().count() == 1,
        "invalid status framing"
    );
    Ok(serde_json::from_str(&line)?)
}

const STATUS: &str = r#"{"op":"status","repo":"app"}"#;
const LOOKUP: &str = r#"{"op":"lookup","query":{"repo":"app","scope":"landed","git_ref":"refs/heads/main","sha":null,"prior_sha":null}}"#;

#[test]
fn non_owner_peer_is_denied_except_for_root_evidence_reads() -> Result<()> {
    let f = Fixture::new("app")?;
    let _job = f.claim("main")?;
    let submit = serde_json::to_string(&Message::Submit {
        query: f.query("main")?,
        retry: true,
    })?;
    for request in [
        STATUS,
        LOOKUP,
        &submit,
        r#"{"op":"gc","repo":"app","dry_run":false}"#,
    ] {
        let (mut client, server) = UnixStream::pair()?;
        let peer = rustix::net::sockopt::socket_peercred(&server)?.uid.as_raw();
        assert_eq!(peer, owner());
        writeln!(client, "{request}")?;
        let served = ipc::serve(server, owner() + 1, &f.engine);
        if peer != 0 {
            assert_eq!(served.unwrap_err().to_string(), "unauthorized socket peer");
        } else if matches!(request, STATUS | LOOKUP) {
            served?;
            let reply: Value = serde_json::from_reader(client)?;
            assert!(reply.get("error").is_none());
        } else {
            served?;
            let reply: Value = serde_json::from_reader(client)?;
            assert_eq!(reply["error"], "unauthorized socket operation");
        }
    }
    Ok(())
}

#[test]
fn verifier_frames_sealed_digests_and_private_receipt() -> Result<()> {
    let f = Fixture::new("app")?;
    let job = f.claim("main")?;
    let dir = f.data.join("jobs").join(job.job_id.to_string());
    let out = dir.join("out");
    fs::create_dir_all(&out)?;
    fs::write(gc::root(&f.data, &f.name).join("measured"), vec![42; 8192])?;
    fs::write(out.join("app"), b"rust bytes")?;
    fs::write(out.join("web.tar"), b"web bytes")?;
    let spec = app_artifacts();
    let hashes = runner::seal(
        &f.data,
        job.job_id,
        owner(),
        &runner::PriorSeal::default(),
        &spec,
    )?;
    fs::write(out.join("app"), b"altered after sealing")?;
    f.engine.finish(&job, Ok(Some(hashes)))?;
    let lookup = frame(&f, LOOKUP)?;
    let status = frame(&f, STATUS)?;
    assert_eq!(
        lookup.as_object().unwrap().keys().collect::<Vec<_>>(),
        ["job", "receipt"]
    );
    assert_eq!(
        lookup["job"],
        json!({"job_id":job.job_id,"identity":job.identity,"state":"passed","reason":""})
    );
    assert_eq!(
        lookup["receipt"]["payload"]["rust_sha256"],
        hash_file(&dir.join("sealed/app"))?
    );
    assert_eq!(
        lookup["receipt"]["payload"]["web_sha256"],
        hash_file(&dir.join("sealed/web.tar"))?
    );
    assert_eq!(fs::read(dir.join("sealed/app"))?, b"rust bytes");
    assert_eq!(
        status,
        json!({"version":1,"repo":f.name,"ok":true,"state":"passed","sha":job.identity.revision.sha,"run_id":1,"attempt":1,"target_bytes":gc::measure(&gc::root(&f.data,&f.name))?})
    );
    assert_eq!(
        f.engine.path(&job).metadata()?.permissions().mode() & 0o777,
        0o600
    );
    fs::remove_file(f.engine.path(&job))?;
    assert!(frame(&f, STATUS)?["error"].is_string());
    assert!(frame(&f, LOOKUP)?["error"].is_string());
    Ok(())
}

#[test]
fn verifier_missing_target_fails_closed_even_after_success() -> Result<()> {
    let f = Fixture::new("app")?;
    let job = f.claim("main")?;
    let target = gc::root(&f.data, &f.name);
    fs::create_dir_all(&target)?;
    fs::write(target.join("probe"), vec![0xAA; 4096])?;
    let out = f.data.join("jobs").join(job.job_id.to_string()).join("out");
    fs::create_dir_all(&out)?;
    fs::write(out.join("app"), b"app")?;
    fs::write(out.join("web.tar"), b"web")?;
    let spec = app_artifacts();
    let hashes = runner::seal(
        &f.data,
        job.job_id,
        owner(),
        &runner::PriorSeal::default(),
        &spec,
    )?;
    f.engine.finish(&job, Ok(Some(hashes)))?;
    assert_eq!(frame(&f, STATUS)?["state"], "passed");
    fs::remove_dir_all(&target)?;
    let response = frame(&f, STATUS)?;
    assert!(response["error"].is_string() && response.get("target_bytes").is_none());
    assert!(f.cli(&["status", "--repo", "app"]).is_err());
    assert!(!target.exists());
    std::os::unix::fs::symlink(f.root.path(), &target)?;
    assert!(frame(&f, STATUS)?["error"].is_string());
    Ok(())
}

#[test]
fn forged_wrong_policy_wrong_attempt_and_omitted_fields_do_not_pass() -> Result<()> {
    let f = Fixture::new("service")?;
    let job = f.claim("main")?;
    f.engine.finish(&job, Ok(None))?;
    let proof = f.engine.read_receipt(&job)?;
    let public = key();
    let mut expected = job.identity.clone();
    expected.attempt += 1;
    assert!(proof
        .verify(public.public_key().as_ref(), &expected, false)
        .is_err());
    expected = job.identity.clone();
    expected.revision.policy_sha256 = "a".repeat(64);
    assert!(proof
        .verify(public.public_key().as_ref(), &expected, false)
        .is_err());
    let mut value = json!(proof);
    assert!(value["payload"]["web_sha256"].is_null());
    for field in ["web_sha256", "rust_sha256"] {
        let mut missing = value.clone();
        missing["payload"].as_object_mut().unwrap().remove(field);
        assert!(serde_json::from_value::<Receipt>(missing).is_err());
    }
    value["payload"]["extra"] = json!(true);
    assert!(serde_json::from_value::<Receipt>(value.clone()).is_err());
    value["payload"].as_object_mut().unwrap().remove("extra");
    value["payload"]["issued_at"] = json!(1);
    atomic(&f.engine.path(&job), &serde_json::to_vec(&value)?, 0o600)?;
    assert!(f.status().is_err());
    assert!(f.client.lookup(&f.query("main")?).is_err());
    Ok(())
}

#[test]
fn batch_binds_each_member_and_never_grants_release_or_closure() -> Result<()> {
    let f = Fixture::new("service")?;
    let job = f.claim("main")?;
    f.engine.finish(&job, Ok(None))?;
    let r = &job.identity.revision;
    let path = f.root.path().join("batch.json");
    let batch = json!({
        "state": "prepared",
        "pr_url": "https://github.com/acme/service/pull/23",
        "projection": {
            "version": 1,
            "boundary": "private_fast",
            "manifest": {
                "manifest_sha256": "f".repeat(64),
                "candidate": {
                    "tip": r.sha,
                    "tree": r.tree,
                    "base": r.prior_sha,
                    "destination": MAIN,
                    "members": [
                        {"id": "one", "head_sha": "a".repeat(40)},
                        {"id": "two", "head_sha": "b".repeat(40)}
                    ],
                    "sources": [
                        {"tasks": ["item-10"]},
                        {"tasks": ["item-20"]}
                    ]
                }
            }
        },
        "tasks": [
            {"member": "one", "task": "item-10", "project": "proj-1"},
            {"member": "two", "task": "item-20", "project": "proj-2"}
        ]
    });
    let observe = |input: &Value, attempt: &str| -> Result<(Value, bool)> {
        fs::write(&path, serde_json::to_vec(input)?)?;
        f.cli(&[
            "observe",
            "--repo",
            "service",
            "--sha",
            &r.sha,
            "--event",
            "push",
            "--ref",
            MAIN,
            "--run-id",
            "1",
            "--attempt",
            attempt,
            "--require-job",
            "local-ci",
            "--batch",
            path.to_str().unwrap(),
        ])
    };
    let (out, ok) = observe(&batch, "1")?;
    assert!(ok, "{out}");
    assert_eq!(out["batch"]["tasks"], batch["tasks"]);
    assert_eq!(out["release_authority"], false);
    assert_eq!(out["delivery"], "awaiting_verification");
    assert!(!observe(&batch, "2")?.1);
    for (pointer, bad) in [
        ("/state", json!("queued")),
        ("/tasks/0/task", json!("item-20")),
        ("/tasks/0/project", json!("item-10")),
        ("/pr_url", json!("https://github.com/wrong/service/pull/1")),
        (
            "/projection/manifest/candidate/sources/0/tasks",
            json!(["item-10", "item-11"]),
        ),
        ("/projection/manifest/candidate/tip", json!("c".repeat(40))),
        (
            "/projection/manifest/candidate/destination",
            json!("refs/heads/other"),
        ),
    ] {
        let mut changed = batch.clone();
        *changed.pointer_mut(pointer).unwrap() = bad;
        let (out, ok) = observe(&changed, "1")?;
        assert!(!ok && out["state"] == "held", "{pointer}");
    }
    Ok(())
}

#[test]
fn gc_honors_leases_and_dry_run_even_when_over_budget() -> Result<()> {
    let f = Fixture::new("example")?;
    let root = gc::root(&f.data, &f.name);
    let live = root.join("f".repeat(64));
    let old = root.join("1".repeat(64));
    let lease = gc::acquire(&live)?;
    drop(gc::acquire(&old)?);
    for dir in [&live, &old] {
        fs::write(dir.join("artifact"), vec![1; 8192])?;
    }
    let preview = gc::prune(&root, 0, true)?;
    assert!(old.is_dir() && live.is_dir());
    assert_eq!(preview.leased, 1);
    let first = gc::prune(&root, 0, false)?;
    assert_eq!(first.removed, preview.removed);
    assert!(!old.exists() && live.is_dir());
    assert!(gc::prune(&root, 0, false)?.removed.is_empty());
    drop(lease);
    gc::prune(&root, 0, false)?;
    assert!(!live.exists());
    let outside = f.root.path().join("unrelated");
    fs::create_dir(&outside)?;
    std::os::unix::fs::symlink(&outside, &live)?;
    assert!(gc::prune(&root, 0, false).is_err());
    assert!(outside.is_dir());
    Ok(())
}

#[test]
fn post_build_gc_prunes_stale_generations_without_wiping_active_target() -> Result<()> {
    let f = Fixture::new("example")?;
    let mut reg = Registry::read(&f.config)?;
    reg.repos.get_mut(&f.name).unwrap().max_bytes = Some(1);
    fs::write(&f.config, toml::to_string(&reg)?)?;
    let engine = f.reopen()?;
    let root = gc::root(&f.data, &f.name);
    let stale = root.join("0".repeat(64));
    drop(gc::acquire(&stale)?);
    fs::write(stale.join("old.rlib"), vec![1; 8192])?;

    f.publish(&engine, &f.query("main")?, true)?;
    let job = engine.claim(&f.name)?.context("missing queued job")?;
    let active = gc::target(&f.data, &f.source, &job.identity.revision)?;
    let result = engine.build(&job, |_| {
        fs::write(active.join("warm.rlib"), vec![2; 8192])?;
        Ok(())
    });
    engine.finish(&job, result)?;

    assert!(
        !stale.exists(),
        "stale unleased generation should be pruned"
    );
    assert!(
        active.join("warm.rlib").is_file(),
        "post-build GC must preserve the active build target even above budget"
    );
    assert_eq!(gc::prune(&root, 0, false)?.removed, vec![active.clone()]);
    assert!(!active.exists());
    Ok(())
}

#[test]
fn offline_remote_divergence_preserves_mirror_and_never_pushes() -> Result<()> {
    let f = Fixture::new("service")?;
    let original = f.engine.sync(&f.name)?;
    let remote = "refs/remotes/origin/main";
    for (name, expected) in [
        ("main", "equal"),
        ("main^", "ahead"),
        ("topic", "behind"),
        ("diverged", "diverged"),
    ] {
        let sha = vcs::rev(&f.source, name)?;
        vcs::git(&f.source, &["update-ref", remote, &sha])?;
        let (out, ok) = f.cli(&["vcs", "divergence", "--repo", "service"])?;
        assert_eq!(out["state"], expected);
        assert_eq!(out["online"], false);
        assert_eq!(ok, matches!(expected, "equal" | "ahead"));
    }
    let other = vcs::rev(&f.source, "diverged")?;
    vcs::git(&f.source, &["update-ref", MAIN, &other])?;
    assert!(f.engine.sync(&f.name).is_err());
    assert_eq!(
        f.cli(&["vcs", "verify", "--repo", "service"])?.0["sha"],
        original
    );
    Ok(())
}

#[test]
fn landed_worker_without_prior_pass_sets_full_gate_env() -> Result<()> {
    let f = Fixture::new("app")?;
    let job = f.claim("main")?;
    let dir = f.data.join("jobs").join(job.job_id.to_string());
    let repo = f.engine.registry.repo(&f.name)?;
    let (_dir, _lease) = runner::stage(
        &f.data,
        job.job_id,
        &job.identity,
        repo,
        owner(),
        runner::PriorSeal::default(),
        false,
    )?;
    let mut request: runner::Request = read_json(&dir.join("request.json"))?;
    request.steps = vec![vec![
        "bash".into(),
        "-ec".into(),
        r#"printf '%s\n' "$LOCAL_CI_BUILD_SHA" "$LOCAL_CI_DIFF_BASE" "$LOCAL_CI_FULL_GATE" "${RUSTC_WRAPPER-unset}" > "$TMPDIR/plan"
exit 1"#
            .into(),
    ]];
    assert!(runner::execute(&dir, &request, 1).is_err());
    assert_eq!(
        fs::read_to_string(dir.join("out/tmp/plan"))?,
        format!(
            "{}\n{}\n1\nunset\n",
            job.identity.revision.sha, job.identity.revision.prior_sha
        )
    );
    Ok(())
}

#[test]
fn stale_web_output_is_rejected_without_relabeling_it() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dist = temp.path();
    let version = dist.join("build.txt");
    let sha = "b".repeat(40);
    fs::write(dist.join("index.html"), b"<main>ready</main>")?;
    assert!(runner::verify_web(dist, &sha).is_err());
    fs::write(&version, "ci")?;
    assert!(runner::verify_web(dist, &sha).is_err());
    assert_eq!(fs::read_to_string(&version)?, "ci");
    fs::write(&version, &sha)?;
    runner::verify_web(dist, &sha)?;
    std::os::unix::fs::symlink(&version, dist.join("copy"))?;
    assert!(runner::verify_web(dist, &sha).is_err());
    Ok(())
}

#[test]
fn declarative_policies_are_enforced_and_each_mirror_restores_offline() -> Result<()> {
    for name in ["service", "app", "web-site", "cli-tool"] {
        let f = Fixture::new(name)?;
        let job = f.claim("main")?;
        let repo = f.engine.registry.repo(name)?;
        let plan = runner::steps(repo, &job.identity);
        let commands: Vec<_> = plan.iter().map(|v| v.join(" ")).collect();
        match name {
            "app" => {
                assert_eq!(
                    commands[0],
                    "pnpm --dir web install --frozen-lockfile --offline"
                );
                assert_eq!(commands[1], "./scripts/checks/run-all.sh");
            }
            "service" => assert!(commands.contains(&format!(
                "python3 scripts/check_version.py {}",
                job.identity.revision.prior_sha
            ))),
            "cli-tool" => {
                assert!(commands.contains(&"./scripts/check-all.sh --full".into()));
                assert!(commands.iter().any(|s| s.contains("cargo clippy")));
                assert!(commands.iter().any(|s| s.contains("cargo build --release")));
            }
            "web-site" => assert!(commands.iter().any(|s| s.ends_with("--release"))),
            _ => unreachable!(),
        }
        let restored = f.root.path().join("restored.git");
        f.cli(&[
            "vcs",
            "restore",
            "--repo",
            name,
            "--output",
            restored.to_str().unwrap(),
        ])?;
        assert_eq!(vcs::verify(&restored)?, job.identity.revision.sha);
    }
    Ok(())
}

#[test]
fn shell_push_detection_tracks_cd_refspecs_and_skips_lookalikes() {
    let cwd = Path::new("/repo");
    for line in [
        "git stash push",
        "git commit -m 'git push'",
        "echo \"git push origin topic\"",
        "git push origin :old",
        "git push -nu origin topic",
        "git push -fd origin old",
        "git push --dry-run origin topic",
        "git log --grep push",
    ] {
        assert!(crate::push::actions(line, cwd).is_empty(), "{line}");
    }
    let pushes = crate::push::actions(
        "(cd ../two && A=1 git -c color.ui=false -C sub push -o ci.skip upstream +topic:main other) ; gh pr merge 1",
        cwd,
    );
    assert_eq!(pushes.len(), 3);
    assert_eq!(pushes[0].cwd, Path::new("/repo/../two/sub"));
    assert_eq!(pushes[0].remote, "upstream");
    assert_eq!(pushes[0].source, "topic");
    assert_eq!(pushes[0].destination.as_deref(), Some("main"));
    assert_eq!(pushes[1].source, "other");
    assert_eq!(pushes[2].cwd, cwd);
    assert_eq!(pushes[2].source, MAIN);
}

#[test]
fn hooks_use_per_conversation_state_idle_filter_block_limit_and_escalation_dedupe() -> Result<()> {
    use crate::hooks;
    use std::time::Duration;
    let f = Fixture::new("example")?;
    f.bootstrap()?;
    let state = f.root.path();
    let post = |conv: &str| {
        hooks::post(
            &json!({"conversationId":conv,"cwd":f.source,"toolCall":{"args":{"CommandLine":"git push origin main"}}}),
            state,
            &f.config,
            &f.client,
        )
    };
    let stop = |conv: &str, reason: &str, idle: bool| {
        hooks::stop(
            &json!({"session_id":conv,"terminationReason":reason,"fullyIdle":idle}),
            state,
            &f.client,
            3,
            Duration::ZERO,
        )
    };
    assert_eq!(post("session-1")?, json!({}));
    assert_eq!(post("session/2")?, json!({}));
    assert_eq!(stop("session-1", "CANCELLED", true)?, json!({}));
    assert_eq!(stop("session-1", "NO_TOOL_CALL", false)?, json!({}));
    assert_eq!(stop("other", "NO_TOOL_CALL", true)?, json!({}));
    for _ in 0..3 {
        assert_eq!(
            stop("session-1", "NO_TOOL_CALL", true)?["decision"],
            "continue"
        );
        post("session-1")?;
    }
    assert_eq!(stop("session-1", "NO_TOOL_CALL", true)?, json!({}));
    assert_eq!(
        stop("session/2", "NO_TOOL_CALL", true)?["decision"],
        "continue"
    );
    let job = f.engine.claim(&f.name)?.unwrap();
    f.engine.finish(&job, Err(anyhow!("synthetic failure")))?;
    let blocked = stop("session/2", "NO_TOOL_CALL", true)?;
    assert!(blocked["reason"].as_str().unwrap().contains("failed"));
    let stub = f.root.path().join("escalate-handler");
    fs::write(
        &stub,
        r#"#!/usr/bin/bash
set -eu
echo "$LOCAL_CI_REPO:$LOCAL_CI_RUN_ID" >> "$0.calls"
echo "escalated"
"#,
    )?;
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o700))?;
    let escalate = || {
        f.cli(&[
            "escalate",
            "--repo",
            "example",
            "--run-id",
            "1",
            "--handler",
            stub.to_str().unwrap(),
        ])
    };
    assert_eq!(escalate()?.0["already_escalated"], false);
    assert_eq!(escalate()?.0["already_escalated"], true);
    assert_eq!(
        fs::read_to_string(stub.with_extension("calls"))?,
        "example:1\n"
    );
    assert_eq!(stop("session/2", "NO_TOOL_CALL", true)?, json!({}));
    let (red, ok) = f.cli(&["watch", "--repo", "example", "--timeout", "0"])?;
    assert!(!ok && red["state"] == "failed");
    Ok(())
}

#[test]
fn lifecycle_hook_runs_only_for_landed_main_targets() {
    let target = Selector {
        repo: "app".into(),
        scope: Scope::Landed,
        git_ref: MAIN.into(),
        sha: Some("1".repeat(40)),
        prior_sha: None,
    };
    let reminder = crate::lifecycle::sync(std::slice::from_ref(&target), |landed| {
        assert_eq!(landed.len(), 1);
        assert_eq!(landed[0].repo, "app");
        Some(json!({"reminder": "Confirm release status for app"}))
    })
    .unwrap();
    assert!(reminder.contains("Confirm release status"));

    let review = Selector {
        scope: Scope::Review,
        ..target.clone()
    };
    assert!(crate::lifecycle::sync(&[review], |_| panic!("unexpected lifecycle sync")).is_none());
    assert!(crate::lifecycle::sync(&[target], |_| None).is_none());
}

#[test]
fn register_is_local_idempotent_and_validates_check_command() -> Result<()> {
    let f = Fixture::new("example")?;
    let path = f.root.path().join("client.toml");
    let register = |name: &str, check: Vec<String>, dry_run: bool| {
        crate::register_in(
            &path,
            crate::Register {
                repo: name.into(),
                path: Some(f.source.clone()),
                github: None,
                max_bytes: None,
                source_root: None,
                dry_run,
                check,
            },
            f.root.path(),
        )
    };
    register("custom", vec!["true".into()], true)?;
    assert!(!path.exists());
    assert!(register("missing-check", vec![], false).is_err());
    register("custom", vec!["true".into()], false)?;
    let first = fs::read(&path)?;
    register("custom", vec!["true".into()], false)?;
    assert_eq!(first, fs::read(path)?);
    assert!(f.cli(&["doctor", "--all"])?.1);
    assert!(
        f.cli(&["ensure-runner", "--repo", "example", "--dry-run"])?
            .1
    );
    Ok(())
}

#[test]
fn symlink_and_hardlinked_artifacts_cannot_be_sealed() -> Result<()> {
    let f = Fixture::new("example")?;
    let dir = f.data.join("jobs/45/out");
    fs::create_dir_all(&dir)?;
    let file = f.root.path().join("other");
    fs::write(&file, "other")?;
    fs::write(dir.join("web.tar"), b"data")?;
    let spec = app_artifacts();
    std::os::unix::fs::symlink(&file, dir.join("app"))?;
    assert!(runner::seal(&f.data, 45, owner(), &runner::PriorSeal::default(), &spec).is_err());
    fs::remove_file(dir.join("app"))?;
    fs::hard_link(&file, dir.join("app"))?;
    assert!(runner::seal(&f.data, 45, owner(), &runner::PriorSeal::default(), &spec).is_err());
    Ok(())
}

#[test]
fn worker_width_tracks_the_calling_threads_kernel_affinity() -> Result<()> {
    use rustix::thread::{sched_getaffinity, sched_setaffinity, CpuSet};

    let allowed = sched_getaffinity(None)?;
    assert_eq!(runner::affinity_jobs()?, u64::from(allowed.count()));
    let first = (0..CpuSet::MAX_CPU)
        .find(|&cpu| allowed.is_set(cpu))
        .context("empty CPU affinity")?;
    std::thread::spawn(move || -> Result<()> {
        let mut one = CpuSet::new();
        one.set(first);
        sched_setaffinity(None, &one)?;
        assert_eq!(runner::affinity_jobs()?, 1);
        Ok(())
    })
    .join()
    .unwrap()?;
    assert_eq!(runner::affinity_jobs()?, u64::from(allowed.count()));
    Ok(())
}

#[test]
fn older_registry_settings_are_validated_and_retired_at_read_time() -> Result<()> {
    let f = Fixture::new("example")?;
    let legacy = format!(
        "broker_socket = \"/run/unused.sock\"\n[repos.example]\npath = {:?}\ncheck = [\"true\"]\nthreads = 1\nmemory_mib = 512\n",
        f.source
    );
    fs::write(&f.config, &legacy)?;
    let cfg = Registry::read(&f.config)?;
    let normalized = toml::to_string(&cfg)?;
    for key in ["broker_socket", "threads", "memory_mib"] {
        assert!(!normalized.contains(key));
    }
    fs::write(&f.config, &normalized)?;
    assert_eq!(
        f.engine.policy(cfg.repo("example")?)?,
        f.engine
            .policy(Registry::read(&f.config)?.repo("example")?)?
    );
    for bad in [
        legacy.replace("/run/", "relative/"),
        legacy.replace("threads = 1", "threads = -1"),
        legacy.replace("memory_mib", "unknown"),
    ] {
        fs::write(&f.config, bad)?;
        assert!(Registry::read(&f.config).is_err());
    }
    Ok(())
}

#[test]
fn descendant_during_execution_keeps_first_evidence_but_only_latest_can_promote() -> Result<()> {
    let f = Fixture::new("example")?;
    let old = f.claim("main")?;
    let query = f.query("main")?;
    f.engine.run_job(&old, |_| {
        let tip = vcs::rev(&f.source, "topic")?;
        vcs::git(&f.source, &["update-ref", MAIN, &tip])?;
        f.advance()?;
        let new = f.client.submit(f.query("main")?, false)?;
        assert_eq!(new.state, State::Queued);
        Ok(())
    })?;
    assert!(f.engine.path(&old).exists());
    assert_eq!(f.client.lookup(&query)?.unwrap().job.state, State::Passed);
    assert_eq!(f.status()?["sha"], vcs::rev(&f.source, MAIN)?);
    assert_eq!(f.status()?["state"], "queued");
    let new = f.engine.claim(&f.name)?.unwrap();
    f.engine
        .run_job(&new, |_| Err(anyhow!("worker terminated")))?;
    assert_eq!(f.status()?["state"], "failed");
    assert!(!f.data.join("jobs/2/src").exists());
    Ok(())
}

#[test]
fn dirty_checkout_cannot_run_and_no_host_environment_is_inherited() -> Result<()> {
    let f = Fixture::new("example")?;
    let job = f.claim("main")?;
    f.engine.run_job(&job, |job_id| {
        let dir = f.data.join("jobs").join(job_id.to_string());
        let mut req: runner::Request = read_json(&dir.join("request.json"))?;
        fs::write(dir.join("src/content"), b"tampered")?;
        assert!(runner::execute(&dir, &req, 1).is_err());
        fs::write(dir.join("src/content"), b"v2")?;
        req.steps = vec![vec![
            "/usr/bin/bash".into(),
            "-c".into(),
            r#"test "$LOCAL_CI_NO_CHECK_CACHE" = 1 && test "$CI" = true && test "$CARGO_BUILD_JOBS" = 1 && test -z "${SSH_AUTH_SOCK+x}${DEPLOY_TOKEN+x}${SECRET_KEY+x}""#.into(),
        ]];
        runner::execute(&dir, &req, 1)
    })?;
    assert_eq!(f.status()?["state"], "passed");
    Ok(())
}

#[test]
fn two_queued_main_pushes_both_run_full_and_retain_distinct_signed_evidence() -> Result<()> {
    let f = Fixture::new("cli-tool")?;
    let first = f.query("main")?;
    f.bootstrap()?;
    let a = f.client.submit(first.clone(), false)?;
    let tip = vcs::rev(&f.source, "topic")?;
    vcs::git(&f.source, &["update-ref", MAIN, &tip])?;
    let second = f.query("main")?;
    f.advance()?;
    let b = f.client.submit(second.clone(), false)?;
    assert_ne!(a.identity.run_id, b.identity.run_id);
    assert_eq!(a.identity.revision.tree, b.identity.revision.tree);
    assert_eq!(b.identity.revision.prior_sha, a.identity.revision.sha);
    for expected in [&a, &b] {
        let job = f.engine.claim(&f.name)?.unwrap();
        assert_eq!(job.job_id, expected.job_id);
        f.engine.run_job(&job, |number| {
            let dir = f.data.join("jobs").join(number.to_string());
            let req: runner::Request = read_json(&dir.join("request.json"))?;
            for reference in ["HEAD", MAIN, "refs/remotes/origin/main"] {
                assert_eq!(
                    vcs::rev(&dir.join("src"), reference)?,
                    expected.identity.revision.sha
                );
            }
            assert!(req
                .steps
                .iter()
                .any(|s| s == &["./scripts/check-all.sh", "--full"]));
            assert!(req
                .steps
                .iter()
                .any(|s| s.starts_with(&["cargo".into(), "clippy".into()])));
            assert!(req.steps.iter().any(|s| s.starts_with(&[
                "cargo".into(),
                "build".into(),
                "--release".into()
            ])));
            Ok(())
        })?;
        let latest = f.status()?;
        assert_eq!(latest["sha"], tip);
        assert_eq!(latest["ok"], expected.job_id == b.job_id);
    }
    let reopened = f.reopen()?;
    for (query, expected) in [(&first, &a), (&second, &b)] {
        let proof = reopened.lookup(query)?.unwrap();
        assert_eq!(proof.job.state, State::Passed);
        proof
            .receipt
            .unwrap()
            .verify(key().public_key().as_ref(), &expected.identity, false)?;
        assert_eq!(
            f.cli(&[
                "status",
                "--repo",
                &f.name,
                "--sha",
                query.sha.as_deref().unwrap()
            ])?
            .0["run_id"],
            expected.identity.run_id
        );
    }
    assert!(reopened.claim(&f.name)?.is_none());
    Ok(())
}

#[test]
fn disjoint_repositories_run_concurrently_with_private_targets() -> Result<()> {
    let f = Fixture::new("example")?;
    let mut cfg = f.engine.registry.clone();
    let mut other = cfg.repo("example")?.clone();
    other.path = f.root.path().join("second");
    source(&other.path)?;
    cfg.repos.insert("second".into(), other);
    let engine = Engine::open(&f.data, cfg, key(), None, owner(), digest(b"engine"))?;
    let q = f.query("main")?;
    let another = Selector {
        repo: "second".into(),
        ..q.clone()
    };
    f.publish(&engine, &q, true)?;
    f.publish(&engine, &another, true)?;
    engine.submit(q.clone(), false)?;
    engine.submit(another.clone(), false)?;
    let a = engine.claim("example")?.unwrap();
    let b = engine.claim("second")?.unwrap();
    assert!(engine.claim("example")?.is_none());
    let barrier = std::sync::Barrier::new(2);
    let run = |job: &Job, other: &Job| -> Result<()> {
        engine.run_job(job, |number| {
            let request = |n: u64| -> Result<runner::Request> {
                read_json(&f.data.join("jobs").join(n.to_string()).join("request.json"))
            };
            let req = request(number)?;
            barrier.wait();
            let peer = request(other.job_id)?;
            ensure!(
                peer.target.is_dir() && req.target.is_dir() && peer.target != req.target,
                "missing distinct concurrent targets"
            );
            let job_dir = f.data.join("jobs").join(number.to_string());
            let mut isolated = runner::sandbox(&f.data, &job_dir, &req.target, false)?;
            let argv: Vec<std::ffi::OsString> =
                isolated.get_args().map(|a| a.to_os_string()).collect();
            let targets_root = req
                .target
                .parent()
                .and_then(Path::parent)
                .context("missing targets root")?;
            let canonical = runner::SandboxPaths::canonical();
            assert_eq!(isolated.get_program(), "/usr/bin/bwrap");
            assert!(argv
                .windows(2)
                .any(|w| { w[0] == "--tmpfs" && w[1] == targets_root.as_os_str() }));
            assert!(argv.windows(3).any(|w| {
                w[0] == "--bind"
                    && w[1] == req.target.as_os_str()
                    && w[2] == canonical.target.as_os_str()
            }));
            assert!(!argv.iter().any(|a| a == peer.target.as_os_str()));
            if Path::new("/usr/bin/bwrap").is_file()
                && Path::new("/proc/sys/kernel/overflowuid").is_file()
            {
                let output = isolated
                    .args([
                        "/usr/bin/bash",
                        "-euc",
                        r#"test -d "$1" && test ! -e "$2" && cat /dev/null && touch "$1/private""#,
                        "sandbox",
                    ])
                    .arg(&canonical.target)
                    .arg(&peer.target)
                    .output()?;
                ensure!(
                    output.status.success(),
                    "target not isolated: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                assert!(req.target.join("private").is_file());
            }
            runner::execute(&job_dir, &req, 1)
        })
    };
    std::thread::scope(|s| -> Result<()> {
        let first = s.spawn(|| run(&a, &b));
        run(&b, &a)?;
        first.join().unwrap()?;
        Ok(())
    })?;
    for query in [q, another] {
        let proof = engine.lookup(&query)?.unwrap();
        assert_eq!(proof.job.state, State::Passed, "{}", proof.job.reason);
    }
    Ok(())
}

#[test]
fn a_review_is_superseded_when_the_branch_advances() -> Result<()> {
    let f = Fixture::new("service")?;
    let mut query = f.query("topic")?;
    let old = f.client.submit(query.clone(), false)?;
    let changed = vcs::rev(&f.source, "main")?;
    vcs::git(&f.source, &["update-ref", "refs/heads/topic", &changed])?;
    query.sha = Some(changed);
    let latest = f.client.submit(query, false)?;
    assert_eq!(f.engine.claim(&f.name)?.unwrap().job_id, latest.job_id);
    assert!(!f.engine.path(&old).exists());
    Ok(())
}

#[test]
fn historical_publish_pass_cannot_deploy_after_new_main() -> Result<()> {
    let f = Fixture::new("web-site")?;
    let job = f.claim("main")?;
    complete_publish(&f, &job)?;
    let old = f.query("main")?;
    let tip = vcs::rev(&f.source, "topic")?;
    vcs::git(&f.source, &["update-ref", MAIN, &tip])?;
    f.advance()?;
    f.client.submit(f.query("main")?, false)?;
    assert_eq!(f.client.lookup(&old)?.unwrap().job.state, State::Passed);
    assert!(f
        .cli(&[
            "deploy",
            "--repo",
            "web-site",
            "--sha",
            old.sha.as_deref().unwrap(),
            "--production",
            "--dry-run"
        ])
        .is_err());
    Ok(())
}

#[test]
fn two_landed_worker_executions_finish_in_order_and_both_signatures_verify() -> Result<()> {
    let f = Fixture::new("example")?;
    let first = f.query("main")?;
    f.bootstrap()?;
    let a = f.client.submit(first.clone(), false)?;
    let tip = vcs::rev(&f.source, "topic")?;
    vcs::git(&f.source, &["update-ref", MAIN, &tip])?;
    let second = f.query("main")?;
    f.advance()?;
    let b = f.client.submit(second.clone(), false)?;
    let mut completed = Vec::new();
    for expected in [&a, &b] {
        let job = f.engine.claim(&f.name)?.unwrap();
        assert!(f.engine.claim(&f.name)?.is_none());
        assert_eq!(job.job_id, expected.job_id);
        f.engine.run_job(&job, |job_id| {
            let dir = f.data.join("jobs").join(job_id.to_string());
            let request: runner::Request = read_json(&dir.join("request.json"))?;
            runner::execute(&dir, &request, 1)?;
            completed.push(request.identity.revision.sha);
            Ok(())
        })?;
    }
    assert_eq!(
        completed,
        [
            a.identity.revision.sha.clone(),
            b.identity.revision.sha.clone()
        ]
    );
    for (query, expected) in [(&first, &a), (&second, &b)] {
        let proof = f.client.lookup(query)?.unwrap();
        assert_eq!(proof.job.state, State::Passed);
        proof
            .receipt
            .unwrap()
            .verify(key().public_key().as_ref(), &expected.identity, false)?;
    }
    assert_eq!(f.status()?["run_id"], b.identity.run_id);
    assert_eq!(f.client.submit(second, false)?.job_id, b.job_id);
    assert!(f.engine.claim(&f.name)?.is_none());
    Ok(())
}

#[test]
fn two_app_jobs_retain_separate_sealed_bytes_and_only_latest_matches_verifier() -> Result<()> {
    let f = Fixture::new("app")?;
    let first = f.query("main")?;
    f.bootstrap()?;
    let first_job = f.client.submit(first.clone(), false)?;
    let tip = vcs::rev(&f.source, "topic")?;
    vcs::git(&f.source, &["update-ref", MAIN, &tip])?;
    let second = f.query("main")?;
    f.advance()?;
    let second_job = f.client.submit(second.clone(), false)?;
    for expected in [&first_job, &second_job] {
        let job = f.engine.claim(&f.name)?.unwrap();
        assert_eq!(job.job_id, expected.job_id);
        f.engine.run_job(&job, |id| {
            let out = f.data.join("jobs").join(id.to_string()).join("out");
            fs::write(out.join("app"), format!("synthetic executable for {id}"))?;
            fs::write(out.join("web.tar"), format!("synthetic web bytes for {id}"))?;
            Ok(())
        })?;
        assert_eq!(frame(&f, STATUS)?["ok"], job.job_id == second_job.job_id);
    }
    let latest = frame(&f, LOOKUP)?;
    assert_eq!(latest["job"]["job_id"], second_job.job_id);
    assert_eq!(latest["receipt"]["payload"]["sha"], tip);
    for (query, job) in [(&first, &first_job), (&second, &second_job)] {
        let proof = f.client.lookup(query)?.unwrap();
        let signed = proof.receipt.unwrap();
        signed.verify(key().public_key().as_ref(), &job.identity, true)?;
        let sealed = f
            .data
            .join("jobs")
            .join(job.job_id.to_string())
            .join("sealed");
        assert_eq!(
            signed.payload.rust_sha256,
            Some(hash_file(&sealed.join("app"))?)
        );
        assert_eq!(
            signed.payload.web_sha256,
            Some(hash_file(&sealed.join("web.tar"))?)
        );
    }
    Ok(())
}

fn complete_publish(f: &Fixture, job: &Job) -> Result<()> {
    f.engine.run_job(job, |id| {
        let src = f.data.join("jobs").join(id.to_string()).join("src");
        for dir in ["dist", "migrations"] {
            fs::create_dir_all(src.join(dir))?;
        }
        fs::write(src.join("dist/index.html"), b"fixture")?;
        Ok(())
    })
}

#[test]
fn production_requires_matching_prior_and_the_sealed_files() -> Result<()> {
    let f = Fixture::new("web-site")?;
    let job = f.claim("main")?;
    complete_publish(&f, &job)?;
    assert!(f
        .cli(&[
            "deploy",
            "--repo",
            "web-site",
            "--production",
            "--dry-run",
            "--prior-sha",
            &"a".repeat(40)
        ])
        .is_err());
    let dir = f.data.join("jobs/1/sealed/dist");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))?;
    fs::remove_file(dir.join("index.html"))?;
    assert!(f
        .cli(&["deploy", "--repo", "web-site", "--production", "--dry-run"])
        .is_err());
    Ok(())
}

#[test]
fn delayed_landing_runs_before_current_tip_and_never_promotes() -> Result<()> {
    let f = Fixture::new("example")?;
    let [first, last] = missed_landings(&f)?;
    f.publish(&f.engine, &first, false)?;
    assert!(f.status().is_err());
    f.publish(&f.engine, &last, false)?;
    let a = f.client.submit(first.clone(), false)?;
    let b = f.client.submit(last.clone(), false)?;
    assert_eq!(a.identity.revision.prior_sha, first.prior_sha.unwrap());
    assert_eq!(b.identity.revision.prior_sha, a.identity.revision.sha);
    assert_eq!(f.engine.claim(&f.name)?.unwrap().job_id, a.job_id);
    f.engine.run_job(&a, |id| {
        let dir = f.data.join("jobs").join(id.to_string());
        runner::execute(&dir, &read_json(&dir.join("request.json"))?, 1)
    })?;
    assert_eq!(f.engine.read_receipt(&a)?.payload.verdict, Verdict::Passed);
    assert_eq!(f.status()?["sha"], last.sha.unwrap());
    assert_eq!(f.status()?["ok"], false);
    assert_eq!(f.engine.claim(&f.name)?.unwrap().job_id, b.job_id);
    Ok(())
}

#[test]
fn signed_failure_survives_retry_and_reopen() -> Result<()> {
    let f = Fixture::new("example")?;
    let first = f.claim("main")?;
    f.engine.finish(&first, Err(anyhow!("checker exited 17")))?;
    let original = fs::read(f.engine.path(&first))?;
    let query = f.query("main")?;
    let retry = f.client.submit(query.clone(), true)?;
    let second = f.engine.claim(&f.name)?.unwrap();
    assert_eq!(second.job_id, retry.job_id);
    f.engine.finish(&second, Ok(None))?;
    let reopened = f.reopen()?;
    assert_eq!(
        reopened.read_receipt(&first)?.payload.verdict,
        Verdict::Failed
    );
    assert_eq!(fs::read(reopened.path(&first))?, original);
    let ledger: Ledger = read_json(&f.data.join("ledger.json"))?;
    assert_eq!(ledger.jobs[0].state, State::Failed);
    assert_eq!(ledger.jobs[0].reason, "checker exited 17");
    let current = reopened.lookup(&query)?.unwrap();
    assert_eq!(current.job.job_id, second.job_id);
    assert_eq!(current.receipt.unwrap().payload.verdict, Verdict::Passed);
    assert!(reopened.claim(&f.name)?.is_none());
    Ok(())
}

#[test]
fn retry_preserves_failed_job_record_while_replacement_is_queued() -> Result<()> {
    let f = Fixture::new("example")?;
    let first = f.claim("main")?;
    f.engine.finish(&first, Err(anyhow!("step failed")))?;
    f.client.submit(f.query("main")?, true)?;
    let ledger: Ledger = read_json(&f.data.join("ledger.json"))?;
    assert_eq!(ledger.jobs[0].reason, "step failed");
    assert_eq!(ledger.jobs[0].state, State::Failed);
    Ok(())
}

#[test]
fn restart_recovers_signed_failure_before_ledger_commit() -> Result<()> {
    let f = Fixture::new("example")?;
    let job = f.claim("main")?;
    let path = f.data.join("ledger.json");
    let pending = fs::read(&path)?;
    f.engine.finish(&job, Err(anyhow!("compile failed")))?;
    atomic(&path, &pending, 0o600)?;
    let reopened = f.reopen()?;
    let proof = reopened.lookup(&f.query("main")?)?.unwrap();
    assert_eq!(proof.job.reason, "compile failed");
    assert_eq!(proof.receipt.unwrap().payload.verdict, Verdict::Failed);
    Ok(())
}

#[test]
fn restart_cleans_superseded_running_review_once() -> Result<()> {
    let f = Fixture::new("example")?;
    let first = f.claim("topic")?;
    let repo = f.engine.registry.repo(&f.name)?;
    let (dir, lease) = runner::stage(
        &f.data,
        first.job_id,
        &first.identity,
        repo,
        owner(),
        runner::PriorSeal::default(),
        false,
    )?;
    vcs::git(&f.source, &["update-ref", "refs/heads/topic", MAIN])?;
    let next = f.client.submit(f.query("topic")?, false)?;
    assert!(dir.join("src").exists() && dir.join("out").exists());
    fs::write(dir.join("tmp/interrupted"), b"partial")?;
    drop(lease);
    f.reopen()?;
    assert!(!dir.join("tmp").exists());
    assert!(!dir.join("src").exists() && !dir.join("out").exists());
    assert!(dir.join("request.json").is_file());
    let again = f.reopen()?;
    assert_eq!(again.claim(&f.name)?.unwrap().job_id, next.job_id);
    assert!(!again.path(&first).exists());
    Ok(())
}

#[test]
fn vcs_dry_run_cannot_create_a_mirror_bundle_or_restore() -> Result<()> {
    let f = Fixture::new("example")?;
    let mirror = vcs::mirror_path(&f.data, &f.name);
    let dry = |action: &str, dest: &Path| {
        f.cli(&[
            "vcs",
            action,
            "--repo",
            "example",
            "--dry-run",
            "--output",
            dest.to_str().unwrap(),
        ])
    };
    let mirror_result = dry("mirror", &mirror);
    let created = mirror.exists();
    f.engine.sync(&f.name)?;
    let bundle = f.root.path().join("backup.bundle");
    let restored = f.root.path().join("restored.git");
    let bundle_result = dry("bundle", &bundle);
    let restore_result = dry("restore", &restored);
    assert_eq!([created, bundle.exists(), restored.exists()], [false; 3]);
    for result in [mirror_result, bundle_result, restore_result] {
        assert!(result.unwrap_err().to_string().contains("--dry-run"));
    }
    Ok(())
}

#[test]
fn review_job_omits_full_gate_env() -> Result<()> {
    let f = Fixture::new("app")?;
    let job = f.claim("topic")?;
    let repo = f.engine.registry.repo(&f.name)?;
    let (dir, _lease) = runner::stage(
        &f.data,
        job.job_id,
        &job.identity,
        repo,
        owner(),
        runner::PriorSeal::default(),
        false,
    )?;
    let mut request: runner::Request = read_json(&dir.join("request.json"))?;
    request.steps = vec![vec![
        "bash".into(),
        "-ec".into(),
        r#"test "$CI" = true && test -z "${LOCAL_CI_FULL_GATE+x}""#.into(),
    ]];
    runner::execute(&dir, &request, 1)?;
    Ok(())
}

#[test]
fn registration_rejects_checkout_outside_source_root_before_writing_config() -> Result<()> {
    let f = Fixture::new("example")?;
    let allowed_root = f.root.path().join("allowed-code");
    fs::create_dir_all(&allowed_root)?;
    let config = f.root.path().join("unreachable.toml");
    let result = crate::register_in(
        &config,
        crate::Register {
            repo: "test-private".into(),
            path: Some(f.source.clone()),
            github: None,
            max_bytes: None,
            source_root: None,
            dry_run: false,
            check: vec!["true".into()],
        },
        &allowed_root,
    );
    assert!(!config.exists());
    assert!(result
        .unwrap_err()
        .to_string()
        .contains(&allowed_root.display().to_string()));
    Ok(())
}

#[test]
fn isolated_worker_copies_offline_sources_without_shared_writes() -> Result<()> {
    let f = Fixture::new("app")?;
    let seeds = f.data.join("cache/dependencies");
    fs::write(seeds.join("cargo/credentials.toml"), "excluded fixture")?;
    fs::create_dir(seeds.join("cargo/target"))?;
    let job = f.claim("topic")?;
    let repo = f.engine.registry.repo(&f.name)?;
    let (dir, _lease) = runner::stage(
        &f.data,
        job.job_id,
        &job.identity,
        repo,
        owner(),
        runner::PriorSeal::default(),
        false,
    )?;
    let mut request: runner::Request = read_json(&dir.join("request.json"))?;
    request.steps = vec![vec![
        "bash".into(),
        "-ec".into(),
        r#"
        test "$CARGO_NET_OFFLINE" = true
        test "$CARGO_HOME" = "$(dirname "$PWD")/out/cargo-home"
        test ! -e "$CARGO_HOME/credentials.toml"
        test ! -e "$CARGO_HOME/target"
        test "$(cat "$CARGO_HOME/registry/cache/package")" = seed
        test "$(cat "$CARGO_HOME/registry/index/package")" = seed
        test "$(cat ../out/pnpm/v10/files/package)" = seed
        echo changed > "$CARGO_HOME/registry/cache/package"
        echo changed > ../out/pnpm/v10/files/package
    "#
        .into(),
    ]];
    runner::execute(&dir, &request, 1)?;
    for file in ["cargo/registry/cache/package", "pnpm/v10/files/package"] {
        assert_eq!(fs::read_to_string(seeds.join(file))?, "seed");
    }
    Ok(())
}

fn missed_landings(f: &Fixture) -> Result<[Selector; 2]> {
    let previous = f.claim("main")?;
    f.engine.finish(&previous, Ok(None))?;
    vcs::git(&f.source, &["update-ref", MAIN, "topic"])?;
    let mut first = f.query("main")?;
    first.prior_sha = Some(previous.identity.revision.sha);
    vcs::git(&f.source, &["update-ref", MAIN, "next"])?;
    let mut last = f.query("main")?;
    last.prior_sha = first.sha.clone();
    Ok([first, last])
}

#[test]
fn two_missed_landings_replay_on_restart_without_a_new_submission() -> Result<()> {
    let f = Fixture::new("example")?;
    let pair = missed_landings(&f)?;
    for query in &pair {
        f.publish(&f.engine, query, false)?;
    }
    f.engine.sync(&f.name)?;
    let engine = f.reopen()?;
    for query in &pair {
        let job = engine.claim(&f.name)?.context("lost a landed revision")?;
        assert_eq!(job.identity.revision.sha, *query.sha.as_ref().unwrap());
        assert_eq!(
            job.identity.revision.prior_sha,
            *query.prior_sha.as_ref().unwrap()
        );
        engine.run_job(&job, |id| {
            let dir = f.data.join("jobs").join(id.to_string());
            runner::execute(&dir, &read_json(&dir.join("request.json"))?, 1)
        })?;
        let proof = engine.lookup(query)?.unwrap();
        assert_eq!(proof.job.state, State::Passed, "{}", proof.job.reason);
        proof
            .receipt
            .unwrap()
            .verify(key().public_key().as_ref(), &job.identity, false)?;
        assert_eq!(engine.status(&f.name)?["ok"], query.sha == pair[1].sha);
    }
    assert!(f.reopen()?.claim(&f.name)?.is_none());
    Ok(())
}

#[test]
fn two_missed_landings_tip_submission_uses_exact_prior() -> Result<()> {
    let f = Fixture::new("example")?;
    let [first, last] = missed_landings(&f)?;
    assert!(f.publish(&f.engine, &last, false).is_err());
    assert!(f.client.submit(last.clone(), false).is_err());
    f.publish(&f.engine, &first, false)?;
    f.publish(&f.engine, &last, false)?;
    let b = f.client.submit(last.clone(), false)?;
    assert_eq!(b.identity.revision.prior_sha, first.sha.clone().unwrap());
    let a = f.engine.claim(&f.name)?.unwrap();
    assert_eq!(a.identity.revision.sha, first.sha.unwrap());
    assert_ne!(a.job_id, b.job_id);
    assert_eq!(f.client.submit(last, false)?.job_id, b.job_id);
    Ok(())
}

#[test]
fn two_missed_landings_omitted_prior_cannot_skip_middle_revision() -> Result<()> {
    let f = Fixture::new("example")?;
    let [first, last] = missed_landings(&f)?;
    assert!(f.client.submit(f.query("main")?, false).is_err());
    f.publish(&f.engine, &first, false)?;
    f.publish(&f.engine, &last, false)?;
    let b = f.client.submit(f.query("main")?, false)?;
    assert_eq!(b.identity.revision.prior_sha, first.sha.unwrap());
    Ok(())
}

#[test]
fn ordinary_submit_cannot_invent_unpublished_landing_history() -> Result<()> {
    let f = Fixture::new("example")?;
    let mut target = f.query("main")?;
    target.prior_sha = Some(vcs::rev(&f.source, "main^")?);
    assert!(f.client.submit(target, false).is_err());
    assert!(f.engine.claim(&f.name)?.is_none());
    Ok(())
}

#[test]
fn publisher_frames_require_strict_pair_fields() -> Result<()> {
    let f = Fixture::new("example")?;
    let request = json!({"op":"record_landing","repo":f.name,"before":vcs::rev(&f.source, "main^")?, "after":vcs::rev(&f.source, MAIN)?});
    let message: Message = serde_json::from_value(request.clone())?;
    assert_eq!(serde_json::to_value(message)?, request);
    for field in ["git_ref", "uid", "job_id", "scope"] {
        let mut invalid = request.clone();
        invalid[field] = json!("spoofed");
        assert!(serde_json::from_value::<Message>(invalid).is_err());
    }
    Ok(())
}

#[test]
fn only_publisher_can_pin_main_and_replay_ack_after_restart() -> Result<()> {
    let f = Fixture::new("example")?;
    let main = f.query("main")?;
    let mut request =
        json!({"repo":f.name,"before":vcs::rev(&f.source, "main^")?, "after":main.sha});
    for op in ["bootstrap_main", "record_landing"] {
        request["op"] = json!(op);
        if owner() != 0 {
            assert_eq!(
                frame(&f, &request.to_string())?["error"],
                "landing publication requires root"
            );
        }
        let unprivileged = ipc::dispatch(
            &f.engine,
            1000,
            1000,
            serde_json::from_value(request.clone())?,
        );
        assert!(unprivileged.is_err());
    }
    assert!(f.publish(&f.engine, &main, false).is_err());
    assert!(f.engine.claim(&f.name)?.is_none());
    let [first, last] = missed_landings(&f)?;
    assert!(f.publish(&f.engine, &last, true).is_err());
    let ack = f.publish(&f.engine, &first, false)?;
    let tip = f.publish(&f.engine, &last, false)?;
    let reopened = f.reopen()?;
    assert_eq!(f.publish(&reopened, &first, false)?, ack);
    assert_eq!(f.publish(&reopened, &last, false)?, tip);
    assert!(reopened.submit(first.clone(), true).is_err());
    let mut wrong = last.clone();
    wrong.prior_sha = main.sha;
    assert!(f.publish(&reopened, &wrong, false).is_err());
    assert!(reopened.submit(wrong, false).is_err());
    let ledger: Ledger = read_json(&f.data.join("ledger.json"))?;
    assert_eq!((ledger.landings.len(), ledger.jobs.len()), (3, 3));
    assert_eq!(ledger.landings[1].after, ledger.landings[2].before);
    assert_eq!(ledger.landings[2].job_id, tip["job_id"]);
    Ok(())
}

#[test]
fn journal_rejects_non_main_history_and_preserves_one_multi_commit_push() -> Result<()> {
    let f = Fixture::new("example")?;
    let p = f.query("main")?;
    let mut topic = f.query("topic")?;
    topic.prior_sha = p.sha.clone();
    assert!(f.publish(&f.engine, &topic, true).is_err());
    f.bootstrap()?;
    assert!(f.publish(&f.engine, &topic, false).is_err());
    let mut divergent = f.query("diverged")?;
    divergent.prior_sha = p.sha.clone();
    assert!(f.publish(&f.engine, &divergent, false).is_err());
    vcs::git(&f.source, &["update-ref", MAIN, "next"])?;
    let mut last = f.query("main")?;
    last.prior_sha = p.sha;
    f.publish(&f.engine, &last, false)?;
    let ledger: Ledger = read_json(&f.data.join("ledger.json"))?;
    assert_eq!(ledger.jobs.len(), 2);
    assert_eq!(
        ledger.jobs[1].identity.revision.prior_sha,
        last.prior_sha.unwrap()
    );
    assert!(f.publish(&f.engine, &topic, false).is_err());
    Ok(())
}

#[test]
fn signed_evidence_files_cannot_be_replaced_even_with_stale_running_ledger() -> Result<()> {
    let f = Fixture::new("example")?;
    let job = f.claim("main")?;
    let receipt = Receipt::issue(
        &key(),
        &job.identity,
        Verdict::Failed,
        None,
        false,
        crate::receipt::Evidence {
            preparation: None,
            job_id: job.job_id,
            runner_binary_sha256: digest(b"engine"),
            gate: None,
        },
    )?;
    let path = f.engine.path(&job);
    publish_evidence(&path.with_extension("reason"), b"original error")?;
    let bytes = serde_json::to_vec(&receipt)?;
    publish_evidence(&path, &bytes)?;
    assert!(f.engine.finish(&job, Ok(None)).is_err());
    assert!(f.engine.finish(&job, Err(anyhow!("other error"))).is_err());
    assert_eq!(fs::read(&path)?, bytes);
    let proof = f.reopen()?.lookup(&f.query("main")?)?.unwrap();
    assert_eq!(proof.job.reason, "original error");
    assert_eq!(proof.receipt.unwrap().payload.verdict, Verdict::Failed);
    Ok(())
}

#[test]
fn mirror_dry_run_cannot_prune_an_existing_ref() -> Result<()> {
    let f = Fixture::new("example")?;
    f.engine.sync(&f.name)?;
    let mirror = vcs::mirror_path(&f.data, &f.name);
    let original = vcs::rev(&mirror, "topic")?;
    vcs::git(&f.source, &["update-ref", "-d", "refs/heads/topic"])?;
    assert!(f
        .cli(&["vcs", "mirror", "--repo", "example", "--dry-run"])
        .is_err());
    assert_eq!(vcs::rev(&mirror, "topic")?, original);
    Ok(())
}

#[test]
fn restart_holds_a_gap_in_the_landing_journal() -> Result<()> {
    let f = Fixture::new("example")?;
    for q in missed_landings(&f)? {
        f.publish(&f.engine, &q, false)?;
    }
    let path = f.data.join("ledger.json");
    let mut ledger: Ledger = read_json(&path)?;
    ledger.landings.remove(1);
    atomic(&path, &serde_json::to_vec(&ledger)?, 0o600)?;
    assert!(f.reopen().is_err());
    Ok(())
}

#[test]
fn rewound_source_cannot_retry_a_historical_landing() -> Result<()> {
    let f = Fixture::new("example")?;
    let previous = f.query("main")?;
    for q in missed_landings(&f)? {
        f.publish(&f.engine, &q, false)?;
    }
    vcs::git(
        &f.source,
        &["update-ref", MAIN, previous.sha.as_ref().unwrap()],
    )?;
    assert!(f.client.submit(previous, true).is_err());
    assert!(f.status().is_err());
    Ok(())
}

#[test]
fn missing_or_linked_sources_fail_before_worker_commands() -> Result<()> {
    for linked in [false, true] {
        let f = Fixture::new("example")?;
        let job = f.claim("main")?;
        let seeds = f.data.join("cache/dependencies/cargo/registry");
        if linked {
            std::os::unix::fs::symlink(seeds.join("index/package"), seeds.join("cache/link"))?;
        } else {
            fs::remove_dir_all(seeds.join("cache"))?;
        }
        f.engine.run_job(&job, |id| {
            let dir = f.data.join("jobs").join(id.to_string());
            runner::execute(&dir, &read_json(&dir.join("request.json"))?, 1)
        })?;
        assert_eq!(f.status()?["state"], "failed");
        assert!(!f.data.join("jobs/1/out").exists());
    }
    Ok(())
}

#[test]
fn runner_upgrade_preserves_the_signed_policy_and_rotation_requeues_once() -> Result<()> {
    let f = Fixture::new("example")?;
    f.bootstrap()?;
    let changed = Engine::open(
        &f.data,
        Registry::read(&f.config)?,
        key(),
        None,
        owner(),
        digest(b"changed"),
    )?;
    let job = changed.claim(&f.name)?.unwrap();
    changed.finish(&job, Ok(None))?;
    let original = f.reopen()?;
    let query = f.query("main")?;
    let same = original.submit(query.clone(), false)?;
    assert_eq!(same.job_id, job.job_id);
    assert_eq!(same.state, State::Passed);
    let receipt = original.read_receipt(&same)?;
    assert_eq!(
        receipt.payload.runner_binary_sha256,
        Some(digest(b"changed"))
    );
    assert_eq!(
        original.doctor_at(&f.name, None)?["runner_binary_sha256"],
        digest(b"engine")
    );
    assert_eq!(
        receipt.payload.verification_policy_sha256,
        Some(same.identity.revision.policy_sha256.clone())
    );
    assert!(original.claim(&f.name)?.is_none());
    let old_config = fs::read(&f.config)?;
    let mut cfg = Registry::read(&f.config)?;
    cfg.repos.get_mut(&f.name).unwrap().check = vec!["false".into()];
    fs::write(&f.config, toml::to_string(&cfg)?)?;
    let rotated = f.reopen()?;
    let retry = rotated.submit(query.clone(), false)?;
    assert_eq!(retry.identity.run_id, job.identity.run_id);
    assert_eq!(retry.identity.attempt, 2);
    assert_ne!(
        retry.identity.revision.policy_sha256,
        same.identity.revision.policy_sha256
    );
    assert_eq!(
        f.reopen()?.submit(query.clone(), false)?.job_id,
        retry.job_id
    );
    fs::write(&f.config, old_config)?;
    let restored = f.reopen()?;
    let current = restored.submit(query, false)?;
    assert_eq!(current.identity.attempt, 3);
    assert_eq!(current.state, State::Queued);
    assert_eq!(
        current.identity.revision.policy_sha256,
        same.identity.revision.policy_sha256
    );
    let ledger = restored.ledger.lock().unwrap();
    ledger.check_history()?;
    assert_eq!(ledger.landings.len(), 1);
    assert_eq!(ledger.jobs.len(), 3);
    assert_eq!(ledger.jobs[1].state, State::Superseded);
    Ok(())
}

fn write_stub(path: &Path, body: &str, mode: u32) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, body)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}

fn run_gc_child(
    mode: &str,
    path_env: Option<&Path>,
    home: &Path,
    tmp: &Path,
    skip_env: Option<&str>,
    hook_bin: Option<&Path>,
) -> Result<()> {
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.env_clear()
        .env("HOME", home)
        .env("TMPDIR", tmp)
        .env("LOCAL_CI_TEST_SCRATCH_GC_CHILD", mode)
        .args([
            "--exact",
            "engine::tests::watch_scratch_gc_child_probe",
            "--nocapture",
        ]);
    if let Some(p) = path_env {
        cmd.env("PATH", p);
    }
    if let Some(v) = skip_env {
        cmd.env("LOCAL_CI_SKIP_POST_MERGE_GC", v);
    }
    if let Some(h) = hook_bin {
        cmd.env("LOCAL_CI_POST_GREEN_HOOK", h);
    }
    let out = cmd.output()?;
    assert!(
        out.status.success(),
        "child {mode} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

#[test]
fn watch_scratch_gc_child_probe() -> Result<()> {
    let Some(mode) = std::env::var("LOCAL_CI_TEST_SCRATCH_GC_CHILD").ok() else {
        return Ok(());
    };
    let path_env = std::env::var("PATH").unwrap_or_default();
    assert!(
        !path_env.split(':').any(|p| p == "/usr/bin" || p == "/bin"),
        "isolated probe must not expose system bin dirs on PATH: {path_env}"
    );
    let f = Fixture::new("example")?;
    let assert_watch =
        |args: &[&str], expect_ok: bool, expect_gc: bool, expect_reminder: bool| -> Result<()> {
            let (out, ok) = f.cli(args)?;
            assert_eq!(ok, expect_ok, "unexpected watch ok for {mode}: {out}");
            assert_eq!(
                out.get("scratch_gc_triggered"),
                expect_gc.then_some(&json!(true)),
                "unexpected scratch_gc_triggered for {mode}: {out}"
            );
            assert_eq!(
                out.get("lifecycle_reminder").is_some(),
                expect_reminder,
                "unexpected lifecycle_reminder for {mode}: {out}"
            );
            if expect_ok {
                assert_eq!(out["state"], "passed");
                assert!(out["receipt"]["signature"]
                    .as_str()
                    .is_some_and(|s| s.len() == 128));
            }
            Ok(())
        };
    match mode.as_str() {
        "negative_paths" => {
            assert_watch(
                &["watch", "--repo", "example", "--timeout", "0"],
                false,
                false,
                false,
            )?;
            let topic = f.claim("topic")?;
            f.engine.finish(&topic, Ok(None))?;
            assert_watch(
                &[
                    "watch",
                    "--repo",
                    "example",
                    "--ref",
                    "refs/heads/topic",
                    "--timeout",
                    "0",
                ],
                true,
                false,
                false,
            )?;
            let mut topic_landed = f.query("topic")?;
            topic_landed.scope = Scope::Landed;
            assert!(!crate::lifecycle::trigger_post_merge_scratch_gc(
                &topic_landed
            ));
            let mut review_q = f.query("main")?;
            review_q.scope = Scope::Review;
            f.client.submit(review_q, false)?;
            let review_job = f.engine.claim(&f.name)?.context("missing review job")?;
            f.engine.finish(&review_job, Ok(None))?;
            assert_watch(
                &[
                    "watch",
                    "--repo",
                    "example",
                    "--ref",
                    MAIN,
                    "--scope",
                    "review",
                    "--timeout",
                    "0",
                ],
                true,
                false,
                false,
            )?;
            let failed = f.claim("main")?;
            f.engine
                .finish(&failed, Err(anyhow!("synthetic failure")))?;
            assert_watch(
                &["watch", "--repo", "example", "--timeout", "0"],
                false,
                false,
                false,
            )?;
        }
        "landed_pass_boundary" => {
            let job = f.claim("main")?;
            f.engine.finish(&job, Ok(None))?;
            let (s_out, s_ok) = f.cli(&["status", "--repo", "example"])?;
            assert!(s_ok && s_out.get("scratch_gc_triggered").is_none());
            let (r_out, r_ok) = f.cli(&["run", "--repo", "example", "--timeout", "0"])?;
            assert!(r_ok && r_out.get("scratch_gc_triggered").is_none());
            let state = f.root.path();
            assert_eq!(
                crate::hooks::post(
                    &json!({"conversationId":"gc-stop","cwd":f.source,"toolCall":{"args":{"CommandLine":"git push origin main"}}}),
                    state,
                    &f.config,
                    &f.client,
                )?,
                json!({})
            );
            let stop_out = crate::hooks::stop(
                &json!({"conversationId":"gc-stop","terminationReason":"NO_TOOL_CALL","fullyIdle":true}),
                state,
                &f.client,
                3,
                std::time::Duration::ZERO,
            )?;
            assert!(stop_out.get("scratch_gc_triggered").is_none());
            assert_watch(
                &["watch", "--repo", "example", "--timeout", "0"],
                true,
                true,
                false,
            )?;
        }
        "pass_trigger"
        | "pass_no_trigger"
        | "pass_trigger_lifecycle"
        | "pass_no_trigger_lifecycle" => {
            let job = f.claim("main")?;
            f.engine.finish(&job, Ok(None))?;
            let expect_gc = matches!(mode.as_str(), "pass_trigger" | "pass_trigger_lifecycle");
            let expect_rem = matches!(
                mode.as_str(),
                "pass_trigger_lifecycle" | "pass_no_trigger_lifecycle"
            );
            assert_watch(
                &["watch", "--repo", "example", "--timeout", "0"],
                true,
                expect_gc,
                expect_rem,
            )?;
        }
        other => anyhow::bail!("unknown child mode: {other}"),
    }
    Ok(())
}

#[test]
fn watch_pass_on_main_triggers_non_blocking_scratch_gc() -> Result<()> {
    use std::time::{Duration, Instant};

    let scratch = tempfile::tempdir()?;
    let stub_dir = scratch.path().join("bin");
    let empty_dir = scratch.path().join("empty-bin");
    let nonexec_dir = scratch.path().join("nonexec-bin");
    let fail_dir = scratch.path().join("fail-bin");
    let hang_dir = scratch.path().join("hang-bin");
    let fake_home = scratch.path().join("home");
    let tmp = scratch.path().join("tmp");
    for d in [
        &stub_dir,
        &empty_dir,
        &nonexec_dir,
        &fail_dir,
        &hang_dir,
        &fake_home,
        &tmp,
    ] {
        fs::create_dir_all(d)?;
    }
    let log = scratch.path().join("systemctl.log");
    let fail_log = scratch.path().join("systemctl-fail.log");
    let hang_log = scratch.path().join("systemctl-hang.log");
    let expected_args = "--user start --no-block local-ci-scratch-gc.service\n";
    write_stub(
        &stub_dir.join("systemctl"),
        &format!("#!/usr/bin/bash\nprintf '%s\\n' \"$*\" >> {log:?}\nexit 0\n"),
        0o700,
    )?;
    write_stub(
        &nonexec_dir.join("systemctl"),
        "#!/usr/bin/bash\nexit 0\n",
        0o644,
    )?;
    write_stub(
        &fail_dir.join("systemctl"),
        &format!("#!/usr/bin/bash\nprintf '%s\\n' \"$*\" >> {fail_log:?}\necho err >&2\nexit 1\n"),
        0o700,
    )?;
    write_stub(
        &hang_dir.join("systemctl"),
        &format!(
            "#!/usr/bin/bash\nprintf '%s\\n' \"$*\" >> {hang_log:?}\nexec /usr/bin/sleep 10\n"
        ),
        0o700,
    )?;
    let post_green_hook = scratch.path().join("post-green-hook");
    write_stub(
        &post_green_hook,
        "#!/usr/bin/bash\nprintf '%s\\n' '{\"reminder\":\"Confirm landing on main\"}'\n",
        0o700,
    )?;

    run_gc_child(
        "landed_pass_boundary",
        Some(&stub_dir),
        &fake_home,
        &tmp,
        None,
        None,
    )?;
    assert_eq!(fs::read_to_string(&log)?, expected_args);
    fs::remove_file(&log)?;

    for allow in ["", "0", "false"] {
        run_gc_child(
            "pass_trigger",
            Some(&stub_dir),
            &fake_home,
            &tmp,
            Some(allow),
            None,
        )?;
    }
    assert_eq!(fs::read_to_string(&log)?.lines().count(), 3);
    fs::remove_file(&log)?;

    run_gc_child(
        "pass_trigger_lifecycle",
        Some(&stub_dir),
        &fake_home,
        &tmp,
        None,
        Some(&post_green_hook),
    )?;
    assert_eq!(fs::read_to_string(&log)?, expected_args);
    fs::remove_file(&log)?;

    run_gc_child(
        "negative_paths",
        Some(&stub_dir),
        &fake_home,
        &tmp,
        None,
        None,
    )?;
    for skip in ["1", "true", "yes", " TRUE "] {
        run_gc_child(
            "pass_no_trigger",
            Some(&stub_dir),
            &fake_home,
            &tmp,
            Some(skip),
            None,
        )?;
    }
    run_gc_child(
        "pass_no_trigger_lifecycle",
        Some(&stub_dir),
        &fake_home,
        &tmp,
        Some("true"),
        Some(&post_green_hook),
    )?;
    assert!(
        !log.exists(),
        "stub systemctl unexpectedly invoked on skipped/non-main/failed paths"
    );

    for missing in [None, Some(empty_dir.as_path()), Some(nonexec_dir.as_path())] {
        run_gc_child("pass_no_trigger", missing, &fake_home, &tmp, None, None)?;
    }
    run_gc_child(
        "pass_no_trigger",
        Some(&fail_dir),
        &fake_home,
        &tmp,
        None,
        None,
    )?;
    assert_eq!(fs::read_to_string(&fail_log)?, expected_args);
    run_gc_child(
        "pass_no_trigger_lifecycle",
        Some(&fail_dir),
        &fake_home,
        &tmp,
        None,
        Some(&post_green_hook),
    )?;

    let started = Instant::now();
    run_gc_child(
        "pass_no_trigger",
        Some(&hang_dir),
        &fake_home,
        &tmp,
        None,
        None,
    )?;
    assert!(
        started.elapsed() < Duration::from_secs(7),
        "timeout did not bound hung systemctl"
    );
    assert_eq!(fs::read_to_string(&hang_log)?, expected_args);
    Ok(())
}

#[test]
fn daemon_admits_only_bootstrapped_main_fast_forwards() -> Result<()> {
    let f = Fixture::new("example")?;
    assert!(f.engine.admit_main(&f.query("main")?)?.is_none());
    f.bootstrap()?;
    let base = vcs::rev(&f.source, MAIN)?;
    assert!(f.engine.admit_main(&f.query("main")?)?.is_none());
    vcs::git(&f.source, &["merge", "--ff-only", "topic"])?;
    let next = vcs::rev(&f.source, MAIN)?;
    let landing = f
        .engine
        .admit_main(&f.query("main")?)?
        .context("expected auto-admitted fast-forward landing")?;
    assert_eq!(landing.before, base);
    assert_eq!(landing.after, next);
    assert!(f.engine.admit_main(&f.query("main")?)?.is_none());
    vcs::git(&f.source, &["reset", "--hard", &base])?;
    assert!(f.engine.admit_main(&f.query("main")?).is_err());
    Ok(())
}

fn next_u64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

fn hex_seed(state: &mut u64, len: usize) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(len);
    while out.len() < len {
        let mut v = next_u64(state);
        for _ in 0..16 {
            if out.len() == len {
                break;
            }
            out.push(HEX[(v & 0xf) as usize] as char);
            v >>= 4;
        }
    }
    out
}

fn extract_bwrap_mounts(cmd: &Command) -> Vec<(String, PathBuf, PathBuf)> {
    let args: Vec<_> = cmd
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let mut mounts = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if matches!(args[i].as_str(), "--bind" | "--ro-bind") && i + 2 < args.len() {
            mounts.push((
                args[i].clone(),
                PathBuf::from(&args[i + 1]),
                PathBuf::from(&args[i + 2]),
            ));
            i += 3;
        } else {
            i += 1;
        }
    }
    mounts
}

#[test]
fn property_sandbox_and_env_are_invariant_across_jobs_and_host_paths() -> Result<()> {
    let repos = ["app", "service", "cli-tool", "web-site", "example"];
    let scopes = [Scope::Landed, Scope::Review];
    let canonical = runner::SandboxPaths::canonical();
    let mut rng = 0x5eed_cafe_1234_9876u64;
    let extra = BTreeMap::new();

    for case in 0..128 {
        let job_a = (next_u64(&mut rng) % 900_000) + 10_000;
        let mut job_b = (next_u64(&mut rng) % 900_000) + 10_000;
        if job_b == job_a {
            job_b += 1;
        }
        let repo = repos[(next_u64(&mut rng) as usize) % repos.len()];
        let scope = scopes[(next_u64(&mut rng) as usize) % scopes.len()];
        let threads = (next_u64(&mut rng) % 16) + 1;
        let incremental = repo == "app";
        let target_hash_a = hex_seed(&mut rng, 64);
        let target_hash_b = hex_seed(&mut rng, 64);
        let sha = hex_seed(&mut rng, 40);
        let prior_sha = hex_seed(&mut rng, 40);
        let tree = hex_seed(&mut rng, 40);
        let policy_sha256 = hex_seed(&mut rng, 64);
        let revision = Revision {
            repo: repo.into(),
            scope,
            git_ref: if scope == Scope::Landed {
                MAIN.into()
            } else {
                "refs/heads/topic".into()
            },
            tree,
            sha,
            prior_sha,
            policy_sha256,
        };
        let with_sccache = (next_u64(&mut rng) & 1) == 1;
        let mk_inherited = |job_id: u64, target_hash: &str| {
            let mut env = BTreeMap::<String, std::ffi::OsString>::new();
            env.insert(
                "RUSTUP_HOME".into(),
                "/usr/local/lib/local-ci/tools/rustup".into(),
            );
            env.insert(
                "HOME".into(),
                format!("/var/lib/local-ci/jobs/{job_id}").into(),
            );
            env.insert("TMPDIR".into(), format!("/tmp/host-job-{job_id}").into());
            env.insert(
                "CARGO_HOME".into(),
                format!("/var/lib/local-ci/jobs/{job_id}/out/cargo-home").into(),
            );
            env.insert(
                "CARGO_TARGET_DIR".into(),
                format!("/var/lib/local-ci/cache/targets/{repo}/{target_hash}").into(),
            );
            env.insert(
                "LOCAL_CI_VERIFY_CACHE".into(),
                format!("/var/lib/local-ci/cache/targets/{repo}/{target_hash}/verify-cache").into(),
            );
            env.insert(
                "LOCAL_CI_RUST_TEST_CACHE".into(),
                format!("/var/lib/local-ci/cache/targets/{repo}/{target_hash}/rust-test-cache")
                    .into(),
            );
            if with_sccache {
                env.insert("SCCACHE_DIR".into(), "/var/cache/local-ci-sccache".into());
                env.insert("SCCACHE_LOCAL_RW_MODE".into(), "READ_ONLY".into());
                env.insert("SCCACHE_MAX_FRAME_LENGTH".into(), "536870912".into());
                env.insert(
                    "SCCACHE_SERVER_UDS".into(),
                    format!("/tmp/local-ci-{job_id}-sccache.sock").into(),
                );
            }
            env
        };

        let env_a = runner::step_env(
            &canonical,
            &revision,
            threads,
            &mk_inherited(job_a, &target_hash_a),
            case % 2 == 0,
            incremental,
            &extra,
        );
        let env_b = runner::step_env(
            &canonical,
            &revision,
            threads,
            &mk_inherited(job_b, &target_hash_b),
            case % 2 == 0,
            incremental,
            &extra,
        );

        assert_eq!(
            env_a, env_b,
            "case {case}: env drifted across job_a={job_a} vs job_b={job_b} repo={repo}"
        );
        assert_eq!(env_a["HOME"], canonical.tmp.as_os_str());
        assert_eq!(env_a["TMPDIR"], canonical.tmp.as_os_str());
        assert_eq!(env_a["CARGO_HOME"], canonical.cargo_home.as_os_str());
        assert_eq!(env_a["CARGO_TARGET_DIR"], canonical.target.as_os_str());
        assert_eq!(
            env_a["LOCAL_CI_VERIFY_CACHE"],
            canonical.target.join("verify-cache").as_os_str()
        );
        assert_eq!(
            env_a["LOCAL_CI_RUST_TEST_CACHE"],
            canonical.target.join("rust-test-cache").as_os_str()
        );
        assert_eq!(env_a["npm_config_cache"], canonical.npm_cache.as_os_str());
        if with_sccache {
            assert_eq!(
                env_a["SCCACHE_SERVER_UDS"],
                canonical.sccache_uds.as_os_str()
            );
        } else {
            assert!(!env_a.contains_key("SCCACHE_SERVER_UDS"));
        }

        let job_a_str = job_a.to_string();
        let job_b_str = job_b.to_string();
        for (k, v) in &env_a {
            let val = v.to_string_lossy();
            assert!(
                !val.contains("/jobs/")
                    && !val.contains(&format!("local-ci-{job_a_str}"))
                    && !val.contains(&format!("local-ci-{job_b_str}"))
                    && !val.contains(&target_hash_a)
                    && !val.contains(&target_hash_b)
                    && !val.contains("/var/lib/local-ci"),
                "case {case}: env {k}={val} leaked host or per-job identity"
            );
        }
    }

    let root = job_fixture_dir()?;
    let data = root.path().join("data");
    let lock_src = root.path().join("lock-src");
    let lock_src_changed = root.path().join("lock-src-changed");
    fs::create_dir_all(&lock_src)?;
    fs::create_dir_all(&lock_src_changed)?;
    fs::write(
        lock_src.join("Cargo.lock"),
        "version = 4\n[[package]]\nname = \"a\"\n",
    )?;
    fs::write(
        lock_src_changed.join("Cargo.lock"),
        "version = 4\n[[package]]\nname = \"b\"\n",
    )?;
    for case in 0..32 {
        let repo = repos[case % repos.len()];
        let scope = scopes[case % scopes.len()];
        let other_scope = if scope == Scope::Landed {
            Scope::Review
        } else {
            Scope::Landed
        };
        let rev_a = Revision {
            repo: repo.into(),
            scope,
            git_ref: MAIN.into(),
            tree: hex_seed(&mut rng, 40),
            sha: hex_seed(&mut rng, 40),
            prior_sha: hex_seed(&mut rng, 40),
            policy_sha256: hex_seed(&mut rng, 64),
        };
        let rev_b = Revision {
            repo: repo.into(),
            scope,
            git_ref: MAIN.into(),
            tree: hex_seed(&mut rng, 40),
            sha: hex_seed(&mut rng, 40),
            prior_sha: hex_seed(&mut rng, 40),
            policy_sha256: hex_seed(&mut rng, 64),
        };
        let rev_other_scope = Revision {
            scope: other_scope,
            ..rev_a.clone()
        };
        assert_eq!(
            gc::target(&data, &lock_src, &rev_a)?,
            gc::target(&data, &lock_src, &rev_b)?,
            "case {case}: gc::target drifted across policy_sha256/sha/tree update"
        );
        assert_ne!(
            gc::target(&data, &lock_src, &rev_a)?,
            gc::target(&data, &lock_src_changed, &rev_a)?,
            "case {case}: gc::target must separate distinct Cargo.lock hashes"
        );
        assert_ne!(
            gc::target(&data, &lock_src, &rev_a)?,
            gc::target(&data, &lock_src, &rev_other_scope)?,
            "case {case}: gc::target must separate review and landed scopes"
        );
    }

    for rel in [
        "cache/dependencies/cargo/registry/index",
        "cache/dependencies/cargo/registry/cache",
        "cache/dependencies/pnpm/v11/files",
    ] {
        let dir = data.join(rel);
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("blob"), "immutable")?;
    }
    fs::write(data.join("cache/dependencies/pnpm/v11/index.db"), "sqlite")?;

    for pnpm in [false, true] {
        let job_a_dir = data.join("jobs/101");
        let job_b_dir = data.join("jobs/987654");
        let target_a = data.join("cache/targets/repo").join("a".repeat(64));
        let target_b = data.join("cache/targets/repo").join("b".repeat(64));
        for dir in [&job_a_dir, &job_b_dir] {
            fs::create_dir_all(dir.join("src"))?;
            fs::create_dir_all(dir.join("out"))?;
            runner::create_scratch(dir, owner())?;
            fs::write(dir.join("request.json"), "{}")?;
        }
        fs::create_dir_all(&target_a)?;
        fs::create_dir_all(&target_b)?;

        let cmd_a = runner::sandbox(&data, &job_a_dir, &target_a, pnpm)?;
        let cmd_b = runner::sandbox(&data, &job_b_dir, &target_b, pnpm)?;
        let mounts_a = extract_bwrap_mounts(&cmd_a);
        let mounts_b = extract_bwrap_mounts(&cmd_b);

        let dests_a: Vec<_> = mounts_a.iter().map(|(k, _, d)| (k, d)).collect();
        let dests_b: Vec<_> = mounts_b.iter().map(|(k, _, d)| (k, d)).collect();
        assert_eq!(dests_a, dests_b, "bwrap mount destinations drifted");
        assert!(mounts_a.iter().any(|(k, s, d)| {
            k == "--bind" && s == &job_a_dir.join("src") && d == &canonical.src
        }));
        assert!(mounts_b.iter().any(|(k, s, d)| {
            k == "--bind" && s == &job_b_dir.join("src") && d == &canonical.src
        }));
        assert!(mounts_a
            .iter()
            .any(|(k, s, d)| { k == "--bind" && s == &target_a && d == &canonical.target }));
        assert!(mounts_b
            .iter()
            .any(|(k, s, d)| { k == "--bind" && s == &target_b && d == &canonical.target }));
        assert!(mounts_a.iter().any(|(k, s, d)| {
            k == "--ro-bind"
                && s == &data.join("cache/dependencies/cargo/registry/cache")
                && d == &canonical.cargo_registry_cache
        }));
        assert!(
            fs::read_dir(job_a_dir.join("out/cargo-home/registry/cache"))?
                .next()
                .is_none(),
            "cargo registry cache must be ro-bind mounted, not copied"
        );
        if pnpm {
            assert!(mounts_a.iter().any(|(k, s, d)| {
                k == "--ro-bind"
                    && s == &data.join("cache/dependencies/pnpm/v11/files")
                    && d == &canonical.pnpm.join("v11/files")
            }));
            assert!(
                fs::read_dir(job_a_dir.join("out/pnpm/v11/files"))?
                    .next()
                    .is_none(),
                "pnpm files must be ro-bind mounted, not copied"
            );
            assert_eq!(
                fs::read_to_string(job_a_dir.join("out/pnpm/v11/index.db"))?,
                "sqlite"
            );
        }
        for dir in [&job_a_dir, &job_b_dir] {
            fs::remove_dir_all(dir)?;
        }
    }
    Ok(())
}

#[test]
fn bwrap_jobs_share_canonical_paths_ro_deps_and_hit_cargo_cache() -> Result<()> {
    if !Path::new("/usr/bin/bwrap").is_file()
        || !Path::new("/proc/sys/kernel/overflowuid").is_file()
    {
        return Ok(());
    }
    let root = job_fixture_dir()?;
    let data = root.path().join("data");
    let deps = data.join("cache/dependencies");
    for rel in [
        "cargo/registry/index",
        "cargo/registry/cache",
        "pnpm/v11/files",
    ] {
        let dir = deps.join(rel);
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("package"), "seed")?;
    }
    fs::write(deps.join("cargo/credentials.toml"), "secret")?;
    fs::write(deps.join("pnpm/v11/index.db"), "seed-db")?;

    let target = data.join("cache/targets/app").join("c".repeat(64));
    fs::create_dir_all(&target)?;

    let canonical = runner::SandboxPaths::canonical();
    let rev = Revision {
        repo: "app".into(),
        scope: Scope::Landed,
        git_ref: MAIN.into(),
        tree: "1".repeat(40),
        sha: "2".repeat(40),
        prior_sha: "3".repeat(40),
        policy_sha256: "4".repeat(64),
    };
    let extra = BTreeMap::new();

    let mut observed = Vec::new();
    for job_id in [11u64, 77u64] {
        let job_dir = data.join("jobs").join(job_id.to_string());
        let src = job_dir.join("src");
        let out = job_dir.join("out");
        fs::create_dir_all(src.join("dep/src"))?;
        fs::create_dir_all(src.join("app/src"))?;
        fs::create_dir_all(&out)?;
        fs::write(
            src.join("Cargo.toml"),
            "[workspace]\nresolver = \"2\"\nmembers = [\"dep\", \"app\"]\n",
        )?;
        fs::write(
            src.join("dep/Cargo.toml"),
            "[package]\nname = \"dep\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )?;
        fs::write(src.join("dep/src/lib.rs"), "pub fn val() -> u32 { 42 }\n")?;
        fs::write(
            src.join("app/Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ndep = { path = \"../dep\" }\n",
        )?;
        fs::write(
            src.join("app/src/lib.rs"),
            "pub fn run() -> u32 { dep::val() }\n",
        )?;

        let mut inherited = BTreeMap::new();
        inherited.insert("SCCACHE_DIR".into(), "/var/cache/local-ci-sccache".into());
        inherited.insert(
            "SCCACHE_SERVER_UDS".into(),
            format!("/tmp/local-ci-{job_id}-sccache.sock").into(),
        );
        let env = runner::step_env(&canonical, &rev, 2, &inherited, false, true, &extra);
        runner::create_scratch(&job_dir, owner())?;
        fs::write(job_dir.join("request.json"), "{}")?;
        let mut cmd = runner::sandbox(&data, &job_dir, &target, true)?;
        cmd.env_clear().envs(&env).args([
            "/usr/bin/bash",
            "-ec",
            r#"
            mkdir -p "$TMPDIR"
            cd /tmp/ci/src
            test ! -e "$CARGO_HOME/credentials.toml"
            test "$(cat "$CARGO_HOME/registry/cache/package")" = seed
            test "$(cat "$CARGO_HOME/registry/index/package")" = seed
            test "$(cat /tmp/ci/out/pnpm/v11/files/package)" = seed
            ! (echo mutate > "$CARGO_HOME/registry/cache/package" 2>/dev/null)
            ! (echo mutate > "$CARGO_HOME/registry/index/package" 2>/dev/null)
            ! (echo mutate > /tmp/ci/out/pnpm/v11/files/package 2>/dev/null)
            echo job-local > /tmp/ci/out/pnpm/v11/index.db
            if [ ! -f "$CARGO_HOME/registry/src/persisted.marker" ]; then
                echo first > "$CARGO_HOME/registry/src/persisted.marker"
            fi
            printf '%s\n' "$PWD" "$HOME" "$TMPDIR" "$CARGO_HOME" "$CARGO_TARGET_DIR" "$LOCAL_CI_VERIFY_CACHE" "$LOCAL_CI_RUST_TEST_CACHE" "$SCCACHE_SERVER_UDS" "$npm_config_cache" "$(cat "$CARGO_HOME/registry/src/persisted.marker")"
            "#,
        ]);
        let output = cmd.output()?;
        ensure!(
            output.status.success(),
            "bwrap job {job_id} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        observed.push(String::from_utf8(output.stdout)?);
        assert!(
            fs::read_dir(out.join("cargo-home/registry/cache"))?
                .next()
                .is_none(),
            "host cargo cache mountpoint should remain empty"
        );
        assert!(
            fs::read_dir(out.join("pnpm/v11/files"))?.next().is_none(),
            "host pnpm files mountpoint should remain empty"
        );
    }

    assert_eq!(observed[0], observed[1]);
    assert!(observed[0].ends_with("first\n"));
    assert_eq!(
        fs::read_to_string(deps.join("cargo/registry/cache/package"))?,
        "seed"
    );
    assert_eq!(
        fs::read_to_string(deps.join("pnpm/v11/files/package"))?,
        "seed"
    );
    assert_eq!(
        fs::read_to_string(deps.join("pnpm/v11/index.db"))?,
        "seed-db"
    );

    let live_cargo_cache = Path::new("/var/lib/local-ci/cache/dependencies/cargo/registry/cache");
    let live_cargo_index = Path::new("/var/lib/local-ci/cache/dependencies/cargo/registry/index");
    let live_rustup = Path::new("/usr/local/lib/local-ci/tools/rustup");
    let live_cargo = Path::new("/usr/local/lib/local-ci/tools/bin/cargo");
    let cfg_if_ver = live_cargo_cache
        .is_dir()
        .then(|| {
            walkdir::WalkDir::new(live_cargo_cache)
                .into_iter()
                .flatten()
                .filter_map(|e| e.file_name().to_str().map(str::to_owned))
                .find_map(|name| {
                    name.strip_prefix("cfg-if-")
                        .and_then(|rest| rest.strip_suffix(".crate"))
                        .map(str::to_owned)
                })
        })
        .flatten();

    if let (Some(ver), true, true, true) = (
        cfg_if_ver,
        live_cargo_index.is_dir(),
        live_rustup.is_dir(),
        live_cargo.is_file() || Path::new("/usr/bin/cargo").is_file(),
    ) {
        let cargo_target = data.join("cache/targets/service").join("d".repeat(64));
        fs::create_dir_all(&cargo_target)?;
        let mut cargo_logs = Vec::new();
        for job_id in [211u64, 977u64] {
            let job_dir = data.join("jobs").join(job_id.to_string());
            let src = job_dir.join("src");
            let out = job_dir.join("out");
            fs::create_dir_all(src.join("src"))?;
            fs::create_dir_all(&out)?;
            fs::write(
                src.join("Cargo.toml"),
                format!(
                    "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\ncfg-if = \"={ver}\"\n"
                ),
            )?;
            fs::write(
                src.join("src/lib.rs"),
                format!(
                    "pub fn v() -> u32 {{ cfg_if::cfg_if! {{ if #[cfg(unix)] {{ {job_id} }} else {{ 0 }} }} }}\n"
                ),
            )?;

            let mut inherited = BTreeMap::new();
            inherited.insert("RUSTUP_HOME".into(), live_rustup.as_os_str().to_owned());
            let env = runner::step_env(&canonical, &rev, 2, &inherited, false, false, &extra);
            runner::create_scratch(&job_dir, owner())?;
            fs::write(job_dir.join("request.json"), "{}")?;
            let mut cmd = runner::sandbox(
                Path::new("/var/lib/local-ci"),
                &job_dir,
                &cargo_target,
                false,
            )?;
            cmd.env_clear().envs(&env).args([
                "/usr/bin/bash",
                "-ec",
                "mkdir -p \"$TMPDIR\" && cd /tmp/ci/src && cargo build --offline -v",
            ]);
            let output = cmd.output()?;
            ensure!(
                output.status.success(),
                "cargo bwrap job {job_id} failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            cargo_logs.push(String::from_utf8(output.stderr)?);
        }
        assert!(
            cargo_logs[0].contains(&format!("Compiling cfg-if v{ver}")),
            "expected cold compile of cfg-if in first job:\n{}",
            cargo_logs[0]
        );
        assert!(
            cargo_logs[1].contains(&format!("Fresh cfg-if v{ver}"))
                && !cargo_logs[1].contains(&format!("Compiling cfg-if v{ver}")),
            "expected cached Fresh cfg-if across distinct job_id:\n{}",
            cargo_logs[1]
        );
        assert!(
            walkdir::WalkDir::new(cargo_target.join("cargo-registry-src"))
                .into_iter()
                .flatten()
                .any(|e| e
                    .file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with("cfg-if-"))),
            "expected unpacked cfg-if to persist in target/cargo-registry-src"
        );
        eprintln!("Offline Cargo compiled cfg-if {ver} in job 211 and reused it in job 977.");
    }
    Ok(())
}

#[test]
fn contiguous_prior_pass_enables_smart_gate_and_sealed_artifact_carry_forward() -> Result<()> {
    let f = Fixture::new("app")?;
    let first = f.claim("main")?;
    let p0 = f.engine.prior_seal(&first.identity.revision);
    assert!(!p0.passed);
    assert_eq!(p0.job_id, None);
    assert_eq!(p0.deploy_kind, runner::DeployKind::Restart);

    let first_out = f
        .data
        .join("jobs")
        .join(first.job_id.to_string())
        .join("out");
    fs::create_dir_all(&first_out)?;
    fs::write(first_out.join("app"), b"sealed-app-v1")?;
    fs::write(first_out.join("web.tar"), b"sealed-web-v1")?;
    let spec = app_artifacts();
    let first_hashes = runner::seal(
        &f.data,
        first.job_id,
        owner(),
        &runner::PriorSeal::default(),
        &spec,
    )?;
    f.engine.finish(&first, Ok(Some(first_hashes.clone())))?;

    let commit_file = |rel: &str, body: &str, msg: &str| -> Result<()> {
        let full = f.source.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(full, body)?;
        vcs::git(&f.source, &["add", rel])?;
        vcs::git(
            &f.source,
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
        Ok(())
    };

    commit_file("docs/note.md", "doc change\n", "docs only")?;
    f.advance()?;
    let second = f.engine.claim(&f.name)?.unwrap();
    let p1 = f.engine.prior_seal(&second.identity.revision);
    assert!(p1.passed);
    assert_eq!(p1.job_id, Some(first.job_id));
    assert_eq!(p1.deploy_kind, runner::DeployKind::Nothing);

    let env_smart = runner::step_env(
        &runner::SandboxPaths::canonical(),
        &second.identity.revision,
        4,
        &BTreeMap::new(),
        p1.passed,
        true,
        &BTreeMap::new(),
    );
    assert!(!env_smart.contains_key("LOCAL_CI_FULL_GATE"));
    assert_eq!(env_smart["CARGO_INCREMENTAL"], "1");
    assert_eq!(
        env_smart["LOCAL_CI_TSC_BUILDINFO"],
        "/tmp/ci/target/web-cache/tsc.tsbuildinfo"
    );
    assert_eq!(
        env_smart["LOCAL_CI_WEB_VENDOR_CACHE"],
        "/tmp/ci/target/web-cache/vendor"
    );

    let second_out = f
        .data
        .join("jobs")
        .join(second.job_id.to_string())
        .join("out");
    fs::create_dir_all(&second_out)?;
    let second_hashes = runner::seal(&f.data, second.job_id, owner(), &p1, &spec)?;
    assert_eq!(second_hashes, first_hashes);
    assert_eq!(
        fs::read(f.data.join(format!("jobs/{}/sealed/app", second.job_id)))?,
        b"sealed-app-v1"
    );
    assert_eq!(
        fs::read(
            f.data
                .join(format!("jobs/{}/sealed/web.tar", second.job_id))
        )?,
        b"sealed-web-v1"
    );
    f.engine.finish(&second, Ok(Some(second_hashes)))?;

    commit_file("web/src/app.ts", "export const v = 2;\n", "web only")?;
    f.advance()?;
    let third = f.engine.claim(&f.name)?.unwrap();
    let p2 = f.engine.prior_seal(&third.identity.revision);
    assert!(p2.passed);
    assert_eq!(p2.job_id, Some(second.job_id));
    assert_eq!(p2.deploy_kind, runner::DeployKind::Web);
    let repo = f.engine.registry.repo(&f.name)?;
    let (third_dir, _lease) = runner::stage(
        &f.data,
        third.job_id,
        &third.identity,
        repo,
        owner(),
        p2.clone(),
        false,
    )?;
    assert_eq!(
        fs::read(third_dir.join("out/.prior-app"))?,
        b"sealed-app-v1"
    );
    fs::write(third_dir.join("out/web.tar"), b"sealed-web-v2")?;
    let third_hashes = runner::seal(&f.data, third.job_id, owner(), &p2, &spec)?;
    assert_eq!(third_hashes.0, first_hashes.0);
    assert_ne!(third_hashes.1, first_hashes.1);
    f.engine.finish(&third, Ok(Some(third_hashes)))?;

    commit_file("crates/core/src/lib.rs", "pub fn x() {}\n", "rust edit")?;
    f.advance()?;
    let fourth = f.engine.claim(&f.name)?.unwrap();
    let p3 = f.engine.prior_seal(&fourth.identity.revision);
    assert!(p3.passed);
    assert_eq!(p3.job_id, Some(third.job_id));
    assert_eq!(p3.deploy_kind, runner::DeployKind::Restart);

    let mut wrong_policy = fourth.identity.revision.clone();
    wrong_policy.policy_sha256 = "f".repeat(64);
    let p_mismatch = f.engine.prior_seal(&wrong_policy);
    assert!(!p_mismatch.passed);
    assert_eq!(p_mismatch.deploy_kind, runner::DeployKind::Restart);
    Ok(())
}

#[test]
fn classify_deploy_paths_matches_fail_closed_rules() {
    use runner::{classify_deploy_paths, DeployKind::*};
    let rules = DeployRules::default();
    assert_eq!(
        classify_deploy_paths(
            [
                "docs/a.md",
                "README.md",
                "verification/state-machine/a.tla",
                "scripts/checks/x.sh"
            ],
            &rules
        ),
        Nothing
    );
    assert_eq!(
        classify_deploy_paths(["docs/a.md", "web/src/main.tsx"], &rules),
        Web
    );
    assert_eq!(
        classify_deploy_paths(["web/src/main.tsx", "crates/core/src/lib.rs"], &rules),
        Restart
    );
    assert_eq!(
        classify_deploy_paths(["sql/migrations/001.sql"], &rules),
        Restart
    );
    assert_eq!(classify_deploy_paths(["Cargo.toml"], &rules), Restart);
    assert_eq!(classify_deploy_paths(["unknown/file.txt"], &rules), Restart);
}

#[test]
fn network_fetch_is_explicit_and_only_changes_the_authorized_repository_policy() -> Result<()> {
    let f = Fixture::new("example")?;
    let mut cfg = f.engine.registry.clone();
    let mut other = cfg.repo("example")?.clone();
    other.path = f.root.path().join("second");
    cfg.repos.insert("second".into(), other);
    assert_eq!(f.engine.doctor_at("example", None)?["network_fetch"], false);
    let old_policy = f.engine.policy(cfg.repo("example")?)?;
    let other_policy = f.engine.policy(cfg.repo("second")?)?;
    let original = toml::to_string(&cfg)?;
    for invalid in [
        format!("network_fetch = [\"/usr/bin/true\"]\n{original}"),
        format!("network = true\n{original}"),
        original.replace("[repos.example]", "[repos.example]\nnetwork_fetch = []"),
        original.replace(
            "[repos.example]",
            "[repos.example]\nnetwork_fetch = [\"./fetch\"]",
        ),
        original.replace(
            "[repos.example]",
            "[repos.example]\nnetwork_fetch = [\"/usr/../tmp/helper\"]",
        ),
        original.replace(
            "[repos.example]",
            "[repos.example]\nnetwork_fetch = [\"/tmp/ci/src/fetch\"]",
        ),
    ] {
        fs::write(&f.config, invalid)?;
        assert!(Registry::read(&f.config).is_err());
    }
    let updated = original.replace(
        "[repos.example]",
        "[repos.example]\nnetwork_fetch = [\"/usr/bin/true\", \"--locked\"]",
    );
    fs::write(&f.config, &updated)?;
    let cfg = Registry::read(&f.config)?;
    let new_policy = f.engine.policy(cfg.repo("example")?)?;
    assert_ne!(old_policy, new_policy);
    assert_eq!(other_policy, f.engine.policy(cfg.repo("second")?)?);
    assert!(cfg.repo("second")?.network_fetch.is_none());
    fs::write(&f.config, updated.replace("--locked", "--changed"))?;
    assert_ne!(
        new_policy,
        f.engine
            .policy(Registry::read(&f.config)?.repo("example")?)?
    );
    Ok(())
}

fn fetch_job(f: &Fixture, args: Vec<String>) -> Result<(Engine, Job)> {
    let mut cfg = f.engine.registry.clone();
    cfg.repos.get_mut(&f.name).unwrap().network_fetch = Some(serde_json::from_value(json!(args))?);
    cfg.validate()?;
    let engine = Engine::open(&f.data, cfg, key(), None, owner(), digest(b"engine"))?;
    let query = f.query("main")?;
    f.publish(&engine, &query, true)?;
    let job = engine.claim(&f.name)?.context("missing fetch job")?;
    assert_eq!(engine.doctor_at(&f.name, None)?["network_fetch"], true);
    assert_eq!(
        job.identity.revision.policy_sha256,
        engine.policy_at(&f.name, &job.identity.revision.sha)?
    );
    Ok((engine, job))
}

#[test]
fn only_dependency_fetch_reaches_the_listener_and_build_uses_fresh_disk_scratch() -> Result<()> {
    use rustix::io::{fcntl_dupfd_cloexec, fcntl_setfd, FdFlags};
    use std::net::TcpListener;

    let f = Fixture::new("example")?;
    let listener = TcpListener::bind(("127.0.0.1", 0))?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port().to_string();
    let host = tempfile::tempdir()?;
    let socket = host.path().join("peer.sock");
    let _peer = UnixListener::bind(&socket)?;
    let inherited = fcntl_dupfd_cloexec(&listener, 96)?;
    let fd = inherited.as_raw_fd().to_string();
    let fetch = vec![
        "/usr/bin/bash".into(),
        "-euc".into(),
        r#"
        test "$PWD" = /tmp
        test "$LOCAL_CI_SOURCE_DIR" = /tmp/ci/src
        test ! -e /tmp/ci/out
        test ! -e /proc/self/fd/"$2"
        test ! -e "$3"
        test "$(stat -c %a /tmp)" = 700
        if (echo changed >"$LOCAL_CI_SOURCE_DIR/content") 2>/dev/null; then exit 1; fi
        readlink /proc/self/ns/net >"$CARGO_TARGET_DIR/fetch.net"
        touch /tmp/fetch-only
        echo connected >"/dev/tcp/127.0.0.1/$1"
        "#
        .into(),
        "fetch".into(),
        port.clone(),
        fd.clone(),
        socket.to_string_lossy().into_owned(),
    ];
    let (engine, job) = fetch_job(&f, fetch)?;
    let dir = f.data.join("jobs").join(job.job_id.to_string());
    engine.run_job(&job, |_| {
        let req: runner::Request = read_json(&dir.join("request.json"))?;
        assert!(req.network_fetch.is_some());
        fcntl_setfd(&inherited, FdFlags::empty())?;
        let mut cmd = runner::prepare(&f.data, &dir, &req)?;
        let (mut peer, _) = listener.accept()?;
        let mut message = String::new();
        peer.read_to_string(&mut message)?;
        assert_eq!(message, "connected\n");
        assert!(dir.join("tmp/fetch/fetch-only").is_file());
        let fetch_net = fs::read_to_string(req.target.join("fetch.net"))?;
        assert_eq!(
            fetch_net.trim(),
            fs::read_link("/proc/self/ns/net")?.to_string_lossy()
        );
        let output = cmd
            .args([
                "/usr/bin/bash",
                "-euc",
                r#"
            test ! -e /tmp/fetch-only
            test ! -e /proc/self/fd/"$2"
            test ! -e "$3"
            test "$(stat -c %a /tmp)" = 700
            test "$(stat -c %d /tmp)" = "$(stat -c %d /tmp/ci/out)"
            test "$(cat /tmp/ci/src/content)" = v2
            test -s /tmp/ci/request.json
            if (echo changed >/tmp/ci/request.json) 2>/dev/null; then exit 1; fi
            if touch /run/marker 2>/dev/null; then exit 1; fi
            if (echo unexpected >"/dev/tcp/127.0.0.1/$1") 2>/dev/null; then exit 1; fi
            touch /tmp/build-only
            readlink /proc/self/ns/net
            "#,
                "build",
                &port,
                &fd,
                &socket.to_string_lossy(),
            ])
            .output()?;
        drop(inherited);
        ensure!(
            output.status.success(),
            "offline build failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let build_net = String::from_utf8(output.stdout)?;
        assert_ne!(fetch_net.trim(), build_net.trim());
        assert!(dir.join("tmp/build/build-only").is_file());
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        eprintln!(
            "Fetch {} reached the listener. Build {} could not connect.",
            fetch_net.trim(),
            build_net.trim()
        );
        Ok(())
    })?;
    assert!(!runner::has_scratch(&f.data, job.job_id)?);
    let proof = engine
        .lookup(&f.query("main")?)?
        .context("missing receipt")?;
    assert_eq!(proof.job.state, State::Passed);
    proof
        .receipt
        .unwrap()
        .verify(key().public_key().as_ref(), &job.identity, false)?;
    Ok(())
}

#[test]
fn failed_fetch_never_starts_a_build_and_removes_partial_scratch() -> Result<()> {
    let f = Fixture::new("example")?;
    let (engine, job) = fetch_job(
        &f,
        vec![
            "/usr/bin/bash".into(),
            "-ec".into(),
            "touch /tmp/partial; exit 17".into(),
        ],
    )?;
    let dir = f.data.join("jobs").join(job.job_id.to_string());
    engine.run_job(&job, |_| {
        let req: runner::Request = read_json(&dir.join("request.json"))?;
        let error = runner::prepare(&f.data, &dir, &req).unwrap_err();
        assert!(dir.join("tmp/fetch/partial").is_file());
        assert!(!dir.join("tmp/build").exists());
        Err(error)
    })?;
    assert!(!runner::has_scratch(&f.data, job.job_id)?);
    let proof = engine
        .lookup(&f.query("main")?)?
        .context("missing failure")?;
    assert_eq!(proof.job.state, State::Failed);
    assert_eq!(proof.receipt.unwrap().payload.verdict, Verdict::Failed);
    Ok(())
}

#[test]
fn cancelled_build_reaps_descendants_and_releases_scratch_and_target() -> Result<()> {
    use std::io::{BufRead, BufReader};
    let f = Fixture::new("example")?;
    let job = f.claim("main")?;
    let dir = f.data.join("jobs").join(job.job_id.to_string());
    f.engine.run_job(&job, |_| {
        let req: runner::Request = read_json(&dir.join("request.json"))?;
        assert!(req.network_fetch.is_none());
        let mut cmd = runner::prepare(&f.data, &dir, &req)?;
        assert!(cmd.get_args().any(|s| s == "--unshare-net"));
        let mut child = cmd.args([
            "/usr/bin/bash", "-ec",
            r#"touch /tmp/in-progress; setsid /usr/bin/bash -c 'echo ready; sleep 1; echo escaped' & wait"#,
        ]).stdout(Stdio::piped()).spawn()?;
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut message = String::new();
        out.read_line(&mut message)?;
        assert_eq!(message.trim(), "ready");
        child.kill()?;
        assert!(!child.wait()?.success());
        assert_eq!(out.read_line(&mut message)?, 0, "detached descendant survived");
        assert!(dir.join("tmp/build/in-progress").exists());
        Err(anyhow!("worker cancelled"))
    })?;
    assert!(!runner::has_scratch(&f.data, job.job_id)?);
    runner::cleanup(&f.data, job.job_id)?;
    let req: runner::Request = read_json(&dir.join("request.json"))?;
    let _lease = gc::acquire(&req.target)?;
    assert_eq!(f.status()?["state"], "failed");
    Ok(())
}

#[test]
fn scratch_refuses_shared_or_substituted_paths_and_cleanup_preserves_foreign_data() -> Result<()> {
    let f = Fixture::new("example")?;
    let job = f.claim("main")?;
    let dir = f.data.join("jobs").join(job.job_id.to_string());
    let foreign = f.root.path().join("foreign");
    fs::create_dir(&foreign)?;
    fs::write(foreign.join("keep"), b"untouched")?;
    f.engine.run_job(&job, |_| {
        let req: runner::Request = read_json(&dir.join("request.json"))?;
        let tmp = dir.join("tmp");
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))?;
        assert!(runner::prepare(&f.data, &dir, &req).is_err());
        fs::remove_dir(&tmp)?;
        std::os::unix::fs::symlink(&foreign, &tmp)?;
        let error = runner::prepare(&f.data, &dir, &req).unwrap_err();
        assert!(!foreign.join("build").exists());
        Err(error)
    })?;
    assert_eq!(fs::read(foreign.join("keep"))?, b"untouched");
    assert!(!runner::has_scratch(&f.data, job.job_id)?);
    std::os::unix::fs::symlink(foreign.join("absent"), dir.join("tmp"))?;
    assert!(runner::has_scratch(&f.data, job.job_id)?);
    runner::cleanup(&f.data, job.job_id)?;
    assert!(!runner::has_scratch(&f.data, job.job_id)?);
    assert_eq!(f.status()?["state"], "failed");
    Ok(())
}

#[test]
fn preflight_validates_storage_without_reconciling_a_running_job() -> Result<()> {
    let f = Fixture::new("app")?;
    let install = Installation {
        layout: RuntimeLayout {
            mode: TrustMode::Root,
            data: f.data.clone(),
            etc: f.root.path().to_path_buf(),
            socket: f.socket.clone(),
            bin: PathBuf::from(BIN),
        },
        registry: f.engine.registry.clone(),
        key: key(),
        legacy_pubkeys: Vec::new(),
        owner: owner(),
        builder: owner() + 1,
        binary: digest(b"runner"),
    };
    let path = f.data.join("ledger.json");
    assert_eq!(install.inspect(&f.data, false)?["jobs"], 0);
    assert!(!path.exists());

    let job = f.claim("main")?;
    assert_eq!(job.state, State::Running);
    let scratch = f.data.join("jobs").join(job.job_id.to_string()).join("tmp");
    fs::create_dir_all(&scratch)?;
    let marker = scratch.join("progress");
    fs::write(&marker, b"running")?;
    let before = fs::read(&path)?;
    assert_eq!(
        install.inspect(&f.data, false)?,
        json!({"ok": true, "repositories": 1, "jobs": 1, "runner_binary_sha256": digest(b"runner")})
    );
    let store = f.data.join("cache/dependencies/pnpm");
    let hidden = f.data.join("offline");
    fs::rename(&store, &hidden)?;
    assert!(install.inspect(&f.data, false).is_err());
    fs::rename(hidden, store)?;
    assert_eq!(fs::read(&path)?, before);
    assert_eq!(fs::read(marker)?, b"running");

    let mut broken: Value = serde_json::from_slice(&before)?;
    broken["landings"] = json!([]);
    fs::write(&path, serde_json::to_vec(&broken)?)?;
    let error = install.inspect(&f.data, false).unwrap_err();
    assert!(error.to_string().contains("missing landing history"));
    Ok(())
}

#[test]
fn worker_refuses_memory_backed_job_scratch() -> Result<()> {
    let shm = Path::new("/dev/shm");
    if !shm.is_dir() || rustix::fs::statfs(shm)?.f_type != libc::TMPFS_MAGIC {
        return Ok(());
    }
    let f = Fixture::new("example")?;
    let dir = tempfile::tempdir_in(shm)?;
    runner::create_scratch(dir.path(), owner())?;
    let target = f.data.join("cache/targets/example").join("b".repeat(64));
    let error = runner::sandbox(&f.data, dir.path(), &target, false).unwrap_err();
    assert!(error.to_string().contains("requires disk storage"));
    assert!(!dir.path().join("tmp/build").exists());
    Ok(())
}

#[test]
fn policy_hash_tracks_committed_graph_and_config_but_ignores_unrelated_source() -> Result<()> {
    let f = Fixture::new("example")?;
    let commit = |name: &str| -> Result<String> {
        vcs::git(&f.source, &["add", "--", name])?;
        vcs::git(
            &f.source,
            &[
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=ci@example.invalid",
                "commit",
                "-m",
                "input",
            ],
        )?;
        f.engine.sync(&f.name)
    };
    let first = f.engine.sync(&f.name)?;
    let mut old = f.engine.policy_at(&f.name, &first)?;
    for name in ["ci-graph.toml", "local-ci.toml"] {
        fs::write(f.source.join(name), "version = 1")?;
        assert_eq!(
            f.engine.doctor_at(&f.name, None)?["verification_policy_sha256"],
            old
        );
        let sha = commit(name)?;
        let new = f.engine.policy_at(&f.name, &sha)?;
        assert_ne!(new, old);
        assert_eq!(f.engine.doctor_at(&f.name, None)?["policy_sha256"], new);
        old = new;
    }
    fs::write(f.source.join("ordinary"), "change")?;
    let changed = commit("ordinary")?;
    assert_eq!(old, f.engine.policy_at(&f.name, &changed)?);
    let first_policy = f.client.call(Message::Doctor {
        repo: f.name.clone(),
        sha: Some(first.clone()),
    })?;
    assert_eq!(
        first_policy["policy_sha256"],
        f.engine.policy_at(&f.name, &first)?
    );
    assert_ne!(first_policy["policy_sha256"], old);
    fs::remove_file(f.source.join("ci-graph.toml"))?;
    std::os::unix::fs::symlink("ordinary", f.source.join("ci-graph.toml"))?;
    let link = commit("ci-graph.toml")?;
    assert!(f.engine.policy_at(&f.name, &link).is_err());
    Ok(())
}

fn gate_fixture(f: &Fixture, outcome: &str, code: u8) -> Result<(Engine, Job)> {
    let mut cfg = f.engine.registry.clone();
    let repo = cfg.repos.get_mut(&f.name).unwrap();
    repo.verification = Some(verdict::Verification {
        compiler: "/usr/bin/true".into(),
        binary: "out/app".into(),
        stages: vec!["check".into(), "test".into()],
    });
    let script = r#"
        mkdir out
        printf candidate >out/app
        hash=$(sha256sum out/app)
        cat >"$LOCAL_CI_VERDICT_PATH.tmp" <<JSON
{
  "schema":"ci.verdict.v1","job_id":$LOCAL_CI_JOB_ID,"attempt":$LOCAL_CI_ATTEMPT,
  "sha":"$LOCAL_CI_BUILD_SHA","tree":"$LOCAL_CI_BUILD_TREE",
  "verification_policy_sha256":"$LOCAL_CI_VERIFICATION_POLICY_SHA256",
  "compiler_sha256":"$LOCAL_CI_COMPILER_SHA256","plan_sha256":"$LOCAL_CI_PLAN_SHA256",
  "binary_sha256":"${hash%% *}","verdict":"$1","duration_ms":12,
  "stages":[
    {"name":"check","verdict":"passed","duration_ms":5,"cpu_ms":6,"peak_rss_bytes":8192,"cache_hits":1},
    {"name":"test","verdict":"$1","duration_ms":5,"cpu_ms":null,"peak_rss_bytes":null,"cache_hits":null}
  ],
  "work_units":{"sql_queries":1000000000,"migration_steps":null,"max_cone_depth":null,"max_reachable_tests":25,"test_only_count":0},
  "cli_replay_token":"bt1_cli","verify_replay_token":"bt1_example","cleanup":{"dangling_paths":[]}
}
JSON
        mv "$LOCAL_CI_VERDICT_PATH.tmp" "$LOCAL_CI_VERDICT_PATH"
        exit "$2"
    "#;
    repo.check = vec![
        "/usr/bin/bash".into(),
        "-ec".into(),
        script.into(),
        "gate".into(),
        outcome.into(),
        code.to_string(),
    ];
    cfg.validate()?;
    let engine = Engine::open(&f.data, cfg, key(), None, owner(), digest(b"runner"))?;
    f.publish(&engine, &f.query("main")?, true)?;
    let job = engine.claim(&f.name)?.context("missing gate job")?;
    Ok((engine, job))
}

fn gate_exit(result: &Result<()>) -> u8 {
    match result {
        Ok(()) => 0,
        Err(error) => error
            .downcast_ref::<verdict::Outcome>()
            .map_or(2, |v| v.exit()),
    }
}

fn run_gate(dir: &Path) -> Result<()> {
    let req = read_json(&dir.join("request.json"))?;
    let exit = gate_exit(&runner::execute(dir, &req, 1));
    verdict::record_exit(dir, &req, Some(i32::from(exit)))?;
    ensure!(exit == 0, "isolated worker exited with status {exit}");
    Ok(())
}

#[test]
fn signed_verdict_reconciles_terminal_process_identity_and_cleanup() -> Result<()> {
    for (outcome, code) in [
        ("passed", 0),
        ("rejected", 1),
        ("stalled", 66),
        ("infra_error", 2),
    ] {
        let f = Fixture::new("example")?;
        let (engine, job) = gate_fixture(&f, outcome, code)?;
        let dir = f.data.join("jobs").join(job.job_id.to_string());
        engine.run_job(&job, |_| {
            let result = run_gate(&dir);
            assert_eq!(gate_exit(&result), code, "outer worker lost {outcome}");
            result
        })?;
        assert!(!runner::has_scratch(&f.data, job.job_id)?);
        let proof = engine.lookup(&f.query("main")?)?.unwrap();
        assert_eq!(
            proof.job.state,
            if code == 0 {
                State::Passed
            } else {
                State::Failed
            }
        );
        let signed = proof.receipt.unwrap();
        signed.verify(key().public_key().as_ref(), &job.identity, false)?;
        let gate = json!(signed.payload.gate);
        assert_eq!(gate["verdict"], outcome);
        assert_eq!(gate["work_units"]["sql_queries"], 1_000_000_000);
        assert_eq!(gate["cli_replay_token"], "bt1_cli");
        assert_eq!(gate["verify_replay_token"], "bt1_example");
        let mut tampered = json!(signed);
        tampered["payload"]["gate"]["duration_ms"] = json!(88);
        assert!(serde_json::from_value::<Receipt>(tampered)?
            .verify(key().public_key().as_ref(), &job.identity, false)
            .is_err());
    }
    Ok(())
}

#[test]
fn malformed_or_mismatched_envelopes_never_authorize_a_pass() -> Result<()> {
    let f = Fixture::new("example")?;
    let (engine, job) = gate_fixture(&f, "passed", 0)?;
    let dir = f.data.join("jobs").join(job.job_id.to_string());
    engine.run_job(&job, |_| {
        run_gate(&dir)?;
        let req: runner::Request = read_json(&dir.join("request.json"))?;
        let plan = req.verification.as_ref().unwrap();
        let raw: Value = read_json(&dir.join("tmp/verified.json"))?;
        let accept = |value| -> Result<()> {
            let envelope: verdict::Envelope = serde_json::from_value(value)?;
            envelope.validate(job.job_id, &job.identity, plan)?;
            envelope.reconcile(Some(0))
        };
        accept(raw.clone())?;
        for (key, value) in [
            ("/schema", json!("ci.verdict.v2")),
            ("/job_id", json!(2)),
            ("/attempt", json!(3)),
            ("/sha", json!("0".repeat(40))),
            ("/tree", json!("0".repeat(40))),
            ("/verification_policy_sha256", json!("0".repeat(64))),
            ("/plan_sha256", json!("0".repeat(64))),
            ("/compiler_sha256", json!("0".repeat(64))),
            ("/binary_sha256", Value::Null),
            ("/cleanup/dangling_paths", json!(["out/leftover"])),
            ("/stages", json!([])),
            ("/stages/0/verdict", json!("rejected")),
            ("/stages/1/name", json!("check")),
            ("/cli_replay_token", json!("")),
            ("/verify_replay_token", json!(" ")),
            ("/work_units/test_only_count", json!(-1)),
            ("/stages/1/duration_ms", json!(99)),
        ] {
            let mut bad = raw.clone();
            *bad.pointer_mut(key).unwrap() = value;
            assert!(accept(bad).is_err(), "unexpectedly accepted {key}");
        }
        let mut missing = raw;
        missing.as_object_mut().unwrap().remove("cli_replay_token");
        assert!(accept(missing).is_err());
        fs::write(dir.join("src/out/app"), b"replaced")?;
        Ok(())
    })?;
    let proof = engine.lookup(&f.query("main")?)?.unwrap();
    assert_eq!(proof.job.state, State::Failed);
    assert!(proof.receipt.unwrap().payload.gate.is_none());
    Ok(())
}

#[test]
fn zero_exit_without_exact_success_and_missing_verdict_both_fail() -> Result<()> {
    for (outcome, code) in [("passed", 1), ("rejected", 0), ("missing", 0)] {
        let f = Fixture::new("example")?;
        let (engine, job) = gate_fixture(&f, outcome, code)?;
        let dir = f.data.join("jobs").join(job.job_id.to_string());
        engine.run_job(&job, |_| {
            if outcome == "missing" {
                Ok(())
            } else {
                let result = run_gate(&dir);
                assert_eq!(gate_exit(&result), 2);
                result
            }
        })?;
        let proof = engine.lookup(&f.query("main")?)?.unwrap();
        assert_eq!(proof.job.state, State::Failed);
        assert!(proof.receipt.unwrap().payload.gate.is_none());
    }
    Ok(())
}

#[test]
fn rotating_the_current_policy_never_requeues_historical_main() -> Result<()> {
    let f = Fixture::new("example")?;
    let first = f.claim("main")?;
    let mut historical = f.query("main")?;
    historical.prior_sha = Some(first.identity.revision.prior_sha.clone());
    f.engine.finish(&first, Ok(None))?;
    vcs::git(&f.source, &["reset", "--hard", "topic"])?;
    f.advance()?;
    let second = f.engine.claim(&f.name)?.unwrap();
    f.engine.finish(&second, Ok(None))?;
    let mut changed = Registry::read(&f.config)?;
    changed.repos.get_mut(&f.name).unwrap().check = vec!["false".into()];
    let engine = Engine::open(&f.data, changed, key(), None, owner(), digest(b"engine"))?;
    assert!(engine.submit(historical.clone(), false).is_err());
    assert!(engine.submit(historical.clone(), true).is_err());
    assert_eq!(
        engine.lookup(&historical)?.unwrap().job.state,
        State::Superseded
    );
    let current = engine.claim(&f.name)?.unwrap();
    assert_eq!(current.identity.run_id, second.identity.run_id);
    assert_eq!(current.identity.attempt, 2);
    assert!(!engine.prior_seal(&current.identity.revision).passed);
    let ledger = engine.ledger.lock().unwrap();
    ledger.check_history()?;
    assert_eq!(ledger.landings.len(), 2);
    assert_eq!(ledger.jobs.len(), 3);
    Ok(())
}

#[test]
fn smart_gate_never_falls_back_to_an_older_pass_after_a_retry() -> Result<()> {
    let f = Fixture::new("example")?;
    let first = f.claim("main")?;
    f.engine.finish(&first, Ok(None))?;
    let mut next = first.identity.revision.clone();
    next.prior_sha = next.sha;
    next.sha = vcs::rev(&f.source, "topic")?;
    next.tree = vcs::git(&f.source, &["rev-parse", "topic^{tree}"])?;
    assert!(f.engine.prior_seal(&next).passed);
    f.engine.submit(f.query("main")?, true)?;
    assert!(!f.engine.prior_seal(&next).passed);
    let retry = f.engine.claim(&f.name)?.unwrap();
    f.engine.finish(&retry, Err(anyhow!("rejected")))?;
    assert!(!f.engine.prior_seal(&next).passed);
    Ok(())
}

#[test]
fn preflight_authenticates_history_without_changing_any_attempt() -> Result<()> {
    let f = Fixture::new("example")?;
    let mut install = Installation {
        layout: RuntimeLayout {
            mode: TrustMode::Root,
            data: f.data.clone(),
            etc: f.root.path().to_path_buf(),
            socket: f.socket.clone(),
            bin: PathBuf::from(BIN),
        },
        registry: f.engine.registry.clone(),
        key: key(),
        legacy_pubkeys: Vec::new(),
        owner: owner(),
        builder: owner() + 1,
        binary: digest(b"runner"),
    };
    let job = f.claim("main")?;
    f.engine.finish(&job, Ok(None))?;
    let failed = f.claim("topic")?;
    f.engine.finish(&failed, Err(anyhow!("failed")))?;
    f.claim("next")?;
    let path = f.data.join("ledger.json");
    let before = fs::read(&path)?;
    let report = install.inspect(&f.data, true)?;
    assert_eq!(report["verified_receipts"], 2);
    assert_eq!(report["verified_passes"], 1);
    assert_eq!(report["verified_failures"], 1);
    assert_eq!(report["skipped_active"], 1);
    assert_eq!(report["skipped_superseded"], 0);
    fs::remove_file(f.engine.path(&failed))?;
    assert_eq!(install.inspect(&f.data, true)?["unsigned_failures"], 1);
    install.key = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).unwrap();
    assert!(install.inspect(&f.data, true).is_err());
    install.key = key();
    fs::remove_file(f.engine.path(&job))?;
    assert!(install.inspect(&f.data, true).is_err());
    assert_eq!(fs::read(&path)?, before);
    Ok(())
}

#[test]
fn legacy_job_fields_parse_roundtrip_and_still_reject_unknown_fields() -> Result<()> {
    let f = Fixture::new("example")?;
    let sha1 = "1".repeat(40);
    let sha2 = "2".repeat(40);
    let sha3 = "3".repeat(40);
    let tree1 = "4".repeat(40);
    let tree2 = "5".repeat(40);
    let tree3 = "6".repeat(40);
    let policy = "7".repeat(64);
    let raw = json!({
        "landings": [
            {"repo": "legacy-master", "before": sha1, "after": sha2, "job_id": 1},
            {"repo": "example", "before": sha1, "after": sha2, "job_id": 3}
        ],
        "jobs": [
            {
                "job_id": 1,
                "identity": {
                    "revision": {
                        "repo": "legacy-master",
                        "scope": "landed",
                        "git_ref": "refs/heads/master",
                        "sha": sha2,
                        "tree": tree1,
                        "prior_sha": sha1,
                        "policy_sha256": policy
                    },
                    "run_id": 1,
                    "attempt": 1
                },
                "state": "passed",
                "reason": ""
            },
            {
                "job_id": 2,
                "kind": {"prepare": {"base_sha": sha2, "diff_base": sha2, "consumed_by_job_id": null}},
                "prepare_detail": "rejected",
                "cancelled": true,
                "identity": {
                    "revision": {
                        "repo": "example",
                        "scope": "landed",
                        "git_ref": "refs/heads/main",
                        "sha": sha3,
                        "tree": tree2,
                        "prior_sha": sha2,
                        "policy_sha256": policy
                    },
                    "run_id": 2,
                    "attempt": 1
                },
                "state": "failed",
                "reason": "candidate checks failed"
            },
            {
                "job_id": 3,
                "identity": {
                    "revision": {
                        "repo": "example",
                        "scope": "landed",
                        "git_ref": "refs/heads/main",
                        "sha": sha2,
                        "tree": tree3,
                        "prior_sha": sha1,
                        "policy_sha256": policy
                    },
                    "run_id": 3,
                    "attempt": 1
                },
                "state": "passed",
                "reason": ""
            }
        ]
    });
    fs::write(f.data.join("ledger.json"), serde_json::to_vec(&raw)?)?;
    let ledger = Ledger::read(&f.data)?;
    assert_eq!(ledger.jobs.len(), 3);
    assert_eq!(ledger.landings.len(), 2);
    assert!(ledger.jobs[1].is_legacy_prepare());
    assert!(!ledger.jobs[2].is_legacy_prepare());
    let found = ledger
        .find(&Selector {
            repo: "example".into(),
            scope: Scope::Landed,
            git_ref: MAIN.into(),
            sha: None,
            prior_sha: None,
        })
        .context("expected landed job")?;
    assert_eq!(found.job_id, 3);

    // Round-trip preserves legacy fields without adding them to regular jobs.
    let roundtrip: Value = serde_json::to_value(&ledger)?;
    assert_eq!(roundtrip["jobs"][1]["kind"], raw["jobs"][1]["kind"]);
    assert_eq!(roundtrip["jobs"][1]["prepare_detail"], "rejected");
    assert_eq!(roundtrip["jobs"][1]["cancelled"], true);
    assert!(roundtrip["jobs"][2].get("kind").is_none());
    assert!(roundtrip["jobs"][2].get("prepare_detail").is_none());
    assert!(roundtrip["jobs"][2].get("cancelled").is_none());

    // Unknown fields remain rejected by deny_unknown_fields.
    let mut bad = raw;
    bad["jobs"][0]["rogue_field"] = json!(true);
    fs::write(f.data.join("ledger.json"), serde_json::to_vec(&bad)?)?;
    assert!(Ledger::read(&f.data).is_err());
    Ok(())
}

#[test]
fn multi_pubkey_verifies_v1_legacy_and_v2_active_and_rejects_v2_legacy() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let etc = tmp.path().join("etc");
    let data = tmp.path().join("data");
    fs::create_dir_all(&etc)?;
    fs::create_dir_all(data.join("receipts/legacy-repo"))?;
    fs::create_dir_all(data.join("receipts/active-repo"))?;

    // Active key via init_key; second init_key must refuse to overwrite.
    let init = crate::receipt::init_key(&etc)?;
    assert_eq!(init["ok"], true);
    assert!(crate::receipt::init_key(&etc).is_err());
    let active_key = crate::receipt::load_key_for_uid(&etc, owner())?;

    // Legacy key placed in etc/legacy-pubkeys/root.pub.
    let legacy_key = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
    let legacy_dir = etc.join("legacy-pubkeys");
    fs::create_dir_all(&legacy_dir)?;
    let legacy_pub_path = legacy_dir.join("root.pub");
    atomic(&legacy_pub_path, legacy_key.public_key().as_ref(), 0o644)?;
    let loaded_legacy = crate::receipt::load_legacy_pubkeys(&etc, Some(owner()))?;
    assert_eq!(loaded_legacy.len(), 1);

    let sha1 = "a".repeat(40);
    let sha2 = "b".repeat(40);
    let tree = "c".repeat(40);
    let policy = "d".repeat(64);
    let id1 = Identity {
        run_id: 1,
        attempt: 1,
        revision: Revision {
            repo: "legacy-repo".into(),
            scope: Scope::Landed,
            git_ref: "refs/heads/master".into(),
            sha: sha2.clone(),
            tree: tree.clone(),
            prior_sha: sha1.clone(),
            policy_sha256: policy.clone(),
        },
    };
    let raw_v1 = format!(
        r#"{{"version":1,"repo":"legacy-repo","scope":"landed","git_ref":"refs/heads/master","sha":"{sha2}","tree":"{tree}","prior_sha":"{sha1}","run_id":1,"attempt":1,"policy_sha256":"{policy}","issued_at":1,"verdict":"passed","rust_sha256":null,"web_sha256":null}}"#
    );
    let sig_v1 = hex::encode(legacy_key.sign(raw_v1.as_bytes()).as_ref());
    let receipt_v1: Receipt =
        serde_json::from_str(&format!(r#"{{"payload":{raw_v1},"signature":"{sig_v1}"}}"#))?;

    let verified = receipt_v1.verify_with_keys(
        Some(active_key.public_key().as_ref()),
        &loaded_legacy,
        &id1,
        false,
        None,
    )?;
    assert_eq!(verified, VerifiedWith::Legacy(legacy_pub_path.clone()));

    let id2 = Identity {
        run_id: 2,
        attempt: 1,
        revision: Revision {
            repo: "active-repo".into(),
            scope: Scope::Landed,
            git_ref: MAIN.into(),
            sha: sha2.clone(),
            tree: tree.clone(),
            prior_sha: sha1.clone(),
            policy_sha256: policy.clone(),
        },
    };
    let receipt_v2 = Receipt::issue(
        &active_key,
        &id2,
        Verdict::Passed,
        None,
        false,
        crate::receipt::Evidence {
            preparation: None,
            job_id: 2,
            runner_binary_sha256: digest(b"runner"),
            gate: None,
        },
    )?;
    assert_eq!(
        receipt_v2.verify_with_keys(
            Some(active_key.public_key().as_ref()),
            &loaded_legacy,
            &id2,
            false,
            None,
        )?,
        VerifiedWith::Active
    );

    // Legacy key MUST NOT verify a version 2 receipt.
    let v2_signed_by_legacy = Receipt::issue(
        &legacy_key,
        &id2,
        Verdict::Passed,
        None,
        false,
        crate::receipt::Evidence {
            preparation: None,
            job_id: 2,
            runner_binary_sha256: digest(b"runner"),
            gate: None,
        },
    )?;
    assert!(v2_signed_by_legacy
        .verify_with_keys(
            Some(active_key.public_key().as_ref()),
            &loaded_legacy,
            &id2,
            false,
            None,
        )
        .is_err());

    // Write ledger + receipts and run read-only audit_history.
    let ledger = Ledger {
        landings: vec![
            Landing {
                repo: "legacy-repo".into(),
                before: sha1.clone(),
                after: sha2.clone(),
                job_id: 1,
            },
            Landing {
                repo: "active-repo".into(),
                before: sha1,
                after: sha2,
                job_id: 2,
            },
        ],
        jobs: vec![
            Job {
                job_id: 1,
                identity: id1,
                state: State::Passed,
                reason: String::new(),
                preparation: None,
                kind: None,
                prepare_detail: None,
                cancelled: None,
            },
            Job {
                job_id: 2,
                identity: id2,
                state: State::Passed,
                reason: String::new(),
                preparation: None,
                kind: None,
                prepare_detail: None,
                cancelled: None,
            },
        ],
    };
    atomic(
        &data.join("ledger.json"),
        &serde_json::to_vec(&ledger)?,
        0o600,
    )?;
    atomic(
        &data.join("receipts/legacy-repo/1.json"),
        &serde_json::to_vec(&receipt_v1)?,
        0o600,
    )?;
    atomic(
        &data.join("receipts/active-repo/2.json"),
        &serde_json::to_vec(&receipt_v2)?,
        0o600,
    )?;

    let (report, ok) = Engine::audit_history(&data, &etc, &[])?;
    assert!(ok, "{report}");
    assert_eq!(report["jobs_total"], 2);
    assert_eq!(report["landings_total"], 2);
    assert_eq!(report["receipts_total"], 2);
    assert_eq!(report["receipts_verified_active"], 1);
    assert_eq!(report["receipts_verified_legacy"], 1);
    assert_eq!(report["receipts_failed"], 0);
    assert_eq!(report["passed_jobs_missing_receipt"], 0);
    assert_eq!(report["repos_seen"], json!(["active-repo", "legacy-repo"]));
    Ok(())
}

#[test]
fn bwrap_hides_user_mode_signer_key_and_rejects_etc_cache_overlap() -> Result<()> {
    if !Path::new("/usr/bin/bwrap").is_file()
        || !Path::new("/proc/sys/kernel/overflowuid").is_file()
    {
        return Ok(());
    }
    let root = job_fixture_dir()?;
    let data = root.path().join("data");
    let etc = root.path().join("etc");
    fs::create_dir_all(&etc)?;
    crate::receipt::init_key(&etc)?;
    let deps = data.join("cache/dependencies/cargo/registry");
    for sub in ["index", "cache"] {
        fs::create_dir_all(deps.join(sub))?;
        fs::write(deps.join(sub).join("seed"), "ok")?;
    }
    let job_dir = data.join("jobs/1");
    fs::create_dir_all(job_dir.join("src"))?;
    fs::create_dir_all(job_dir.join("out"))?;
    runner::create_scratch(&job_dir, owner())?;
    let target = gc::root(&data, "app").join("a".repeat(64));
    fs::create_dir_all(&target)?;
    fs::write(job_dir.join("request.json"), "{}")?;

    let req = runner::Request {
        job_id: 1,
        preparing: false,
        identity: Identity {
            run_id: 1,
            attempt: 1,
            revision: Revision {
                repo: "app".into(),
                scope: Scope::Landed,
                git_ref: MAIN.into(),
                sha: "a".repeat(40),
                tree: "b".repeat(40),
                prior_sha: "c".repeat(40),
                policy_sha256: "d".repeat(64),
            },
        },
        target,
        steps: vec![vec!["true".into()]],
        prior: runner::PriorSeal::default(),
        pnpm: false,
        incremental: false,
        network_fetch: None,
        verification: None,
        env: BTreeMap::new(),
        artifacts: None,
    };
    let bin = std::env::current_exe()?;
    let layout = RuntimeLayout {
        mode: TrustMode::User,
        data: data.clone(),
        etc: etc.clone(),
        socket: root.path().join("local-ci.sock"),
        bin: bin.clone(),
    };
    let (mut cmd, sandbox_bin) = runner::prepare_for_worker(&layout, &job_dir, &req, &bin)?;
    assert_eq!(sandbox_bin, PathBuf::from("/tmp/ci/local-ci"));
    let key_path = etc.join("ci-signer.key");
    let home_key = crate::config::home()?.join(".config/local-ci/ci-signer.key");
    let output = cmd
        .args([
            "/usr/bin/bash",
            "-ec",
            &format!(
                "test ! -e {:?} && test ! -e /etc/local-ci/ci-signer.key && test ! -e {:?} && test -x /tmp/ci/local-ci",
                key_path, home_key
            ),
        ])
        .output()?;
    assert!(
        output.status.success(),
        "bwrap probe failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[test]
fn gc_all_honors_max_total_bytes_keep_newest_per_repo_and_leases() -> Result<()> {
    let f = Fixture::new("alpha")?;
    let mut cfg = f.engine.registry.clone();
    let mut beta_repo = cfg.repo("alpha")?.clone();
    beta_repo.path = f.root.path().join("beta");
    source(&beta_repo.path)?;
    cfg.repos.insert("beta".into(), beta_repo);

    let alpha_root = gc::root(&f.data, "alpha");
    let beta_root = gc::root(&f.data, "beta");
    let a1 = alpha_root.join("1".repeat(64));
    let a2 = alpha_root.join("2".repeat(64));
    let a_leased = alpha_root.join("3".repeat(64));
    let b1 = beta_root.join("4".repeat(64));
    let b2 = beta_root.join("5".repeat(64));

    let fill = |dir: &Path| -> Result<()> {
        let _lease = gc::acquire(dir)?;
        fs::write(dir.join("blob"), vec![7u8; 64 * 1024])?;
        std::thread::sleep(std::time::Duration::from_millis(15));
        Ok(())
    };
    fill(&a1)?;
    fill(&b1)?;
    fill(&a2)?;
    fill(&b2)?;
    let _active_lease = gc::acquire(&a_leased)?;
    fs::write(a_leased.join("blob"), vec![7u8; 64 * 1024])?;

    // Dry run must not remove anything.
    let preview = gc::prune_all(&f.data, &cfg, Some(1), 1, true)?;
    assert!(preview.dry_run);
    assert_eq!(preview.keep_newest_per_repo, 1);
    assert_eq!(preview.max_total_bytes, Some(1));
    assert_eq!(preview.leased, 1);
    assert_eq!(preview.removed.len(), 2);
    assert!(a1.exists() && b1.exists() && a2.exists() && b2.exists() && a_leased.exists());

    // Live run evicts oldest (a1, b1), keeps newest per repo (a2, b2) and leased (a_leased).
    let actual = gc::prune_all(&f.data, &cfg, Some(1), 1, false)?;
    assert!(!actual.dry_run);
    assert_eq!(actual.leased, 1);
    assert_eq!(actual.removed.len(), 2);
    assert!(!a1.exists() && !b1.exists());
    assert!(a2.exists() && b2.exists() && a_leased.exists());

    // Also verify Message::GcAll through IPC dispatch.
    let (reply, _) = ipc::dispatch(
        &f.engine,
        owner(),
        owner(),
        ipc::Message::GcAll {
            dry_run: true,
            max_total_bytes: Some(64_424_509_440),
            keep_newest_per_repo: Some(1),
        },
    )?;
    assert_eq!(reply["max_total_bytes"], 64_424_509_440u64);
    assert_eq!(reply["keep_newest_per_repo"], 1);
    assert_eq!(reply["leased"], 1);
    Ok(())
}

#[test]
fn ipc_streaming_subscribe_wait_and_adr07_zero_amplification_soak() -> Result<()> {
    use std::io::BufRead;

    let f = Fixture::new("demo")?;
    // Record a landed commit + pass it so `Message::Status` succeeds cleanly.
    let base = vcs::rev(&f.source, "main~1")?;
    let head = vcs::rev(&f.source, "main")?;
    f.engine
        .record_landing(f.name.clone(), base, head, Publication::Bootstrap)?;
    let job = f.engine.claim(&f.name)?.context("missing job")?;
    f.engine.finish(&job, Ok(None))?;

    // Spin up a concurrent AF_UNIX listener matching `ipc::daemon` (one thread per peer).
    let push_sock = PathBuf::from(format!(
        "/proc/self/fd/{}/push.sock",
        f._socket_dir.as_raw_fd()
    ));
    let listener = UnixListener::bind(&push_sock)?;
    let server_engine = f.engine.clone();
    let _accept = std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let eng = server_engine.clone();
            std::thread::spawn(move || {
                let _ = ipc::serve(stream, owner(), &eng);
            });
        }
    });
    let push_client = Client::fixture(push_sock);

    let ro = f.engine.store.open_readonly()?;
    let (events_before, transitions_before, submissions_before) = ro.row_counts()?;
    let baseline_seq = ro.max_event_seq()?;

    // 1. Connect streaming subscriber over AF_UNIX and verify handshake + contract_sha256.
    let (handshake, mut sub_reader) = push_client.subscribe(baseline_seq, false)?;
    assert_eq!(handshake["kind"], "handshake");
    assert_eq!(handshake["schema_version"], 1);
    assert_eq!(
        handshake["contract_sha256"].as_str(),
        Some(crate::store::contract_sha256_v1().as_str())
    );

    // 2. Start a concurrent zero-polling `Wait` call blocked on the Condvar.
    let wait_client = Client::fixture(PathBuf::from(format!(
        "/proc/self/fd/{}/push.sock",
        f._socket_dir.as_raw_fd()
    )));
    let wait_handle =
        std::thread::spawn(move || wait_client.wait_events(baseline_seq, 10_000, false));

    // 3. ADR-07 Zero-Amplification Soak: 100 `land status` + 100 `status` reads!
    for _ in 0..100 {
        let land_st = push_client.call(Message::LandStatus {
            repo: Some(f.name.clone()),
        })?;
        assert_eq!(land_st["ok"], true);
        let ci_st = push_client.call(Message::Status {
            repo: f.name.clone(),
        })?;
        assert_eq!(ci_st["ok"], true);
    }

    // Verify ZERO DB rows/events were emitted by all 200 read calls!
    let (events_after_reads, transitions_after_reads, submissions_after_reads) = ro.row_counts()?;
    assert_eq!(
        events_after_reads, events_before,
        "reads must emit 0 events_outbox rows"
    );
    assert_eq!(
        transitions_after_reads, transitions_before,
        "reads must emit 0 sm_transitions rows"
    );
    assert_eq!(
        submissions_after_reads, submissions_before,
        "reads must emit 0 submissions rows"
    );

    // 4. Execute 1 submission wave (submit v1, then submit v2 auto-superseding v1).
    vcs::git(&f.source, &["checkout", "topic"])?;
    let sub1 = push_client.call(Message::LandSubmit(crate::land::LandSubmitArgs {
        repo: f.source.to_string_lossy().into_owned(),
        task: Some("task_soak".into()),
        fixes_breaker: None,
        repair_of: None,
        intent_json: r#"{"wave":1}"#.into(),
    }))?;
    assert_eq!(sub1["ok"], true);

    vcs::git(&f.source, &["checkout", "next"])?;
    // Move topic branch to next so (task_id, branch) matches and triggers auto-supersede.
    vcs::git(&f.source, &["checkout", "-B", "topic"])?;
    let sub2 = push_client.call(Message::LandSubmit(crate::land::LandSubmitArgs {
        repo: f.source.to_string_lossy().into_owned(),
        task: Some("task_soak".into()),
        fixes_breaker: None,
        repair_of: None,
        intent_json: r#"{"wave":1,"rev":2}"#.into(),
    }))?;
    assert_eq!(sub2["ok"], true);
    assert_eq!(sub2["superseded_id"], sub1["submission"]["submission_id"]);

    // 5. Verify exact 1:1 edge-to-event cardinality:
    //    sub1 queued (1) + sub1 superseded (1) + sub2 queued (1) = 3 events & 3 transitions!
    let (events_after_wave, transitions_after_wave, submissions_after_wave) = ro.row_counts()?;
    assert_eq!(events_after_wave - events_before, 3);
    assert_eq!(transitions_after_wave - transitions_before, 3);
    assert_eq!(submissions_after_wave - submissions_before, 2);

    // 6. Verify `Wait` woke immediately via Condvar without polling and returned real events.
    let wait_reply = wait_handle.join().unwrap()?;
    assert_eq!(wait_reply["kind"], "wait");
    assert_eq!(wait_reply["timed_out"], false);
    assert_eq!(
        wait_reply["contract_sha256"].as_str(),
        Some(crate::store::contract_sha256_v1().as_str())
    );
    assert!(!wait_reply["events"].as_array().unwrap().is_empty());

    // 7. Verify streaming `Subscribe` received all 3 exact NDJSON frames in order!
    let mut kinds = Vec::new();
    for _ in 0..3 {
        let mut line = String::new();
        let n = sub_reader.read_line(&mut line)?;
        assert!(n > 0, "unexpected EOF on subscribe stream");
        let frame: Value = serde_json::from_str(&line)?;
        assert_eq!(frame["kind"], "event");
        kinds.push(frame["event_kind"].as_str().unwrap().to_owned());
    }
    assert_eq!(
        kinds,
        vec![
            "submission.queued",
            "submission.superseded",
            "submission.queued"
        ]
    );

    // Drop reader & close event bus cleanly.
    drop(sub_reader);
    f.engine.events.close();
    Ok(())
}

#[test]
fn parse_commit_provenance_handles_trailers_and_unknown() {
    let with_trailers = "\
feat(ci): wire real provenance

Detailed body explaining why.

Author-Agent: antigravity
Author-Model: gemini-4-neon-high
Integrator-Agent: local-ci
Integrator-Model: none
Task: init_f1f2a916f5
Project: local-ci
";
    let parsed = parse_commit_provenance(with_trailers);
    assert_eq!(parsed.provenance_status, "trailer");
    let author: Value =
        serde_json::from_str(parsed.author_provenance_json.as_deref().unwrap()).unwrap();
    assert_eq!(author["agent"], "antigravity");
    assert_eq!(author["model"], "gemini-4-neon-high");
    assert_eq!(author["task"], "init_f1f2a916f5");
    assert_eq!(author["project"], "local-ci");
    let integrator: Value =
        serde_json::from_str(parsed.integrator_provenance_json.as_deref().unwrap()).unwrap();
    assert_eq!(integrator["agent"], "local-ci");
    assert_eq!(integrator["model"], "none");

    let lifeos_trailers = "\
fix(blood): check harness aliases

Harness: codex
Model: gpt-5
Session: codex:worker-1
Task: task_42
";
    let parsed_lifeos = parse_commit_provenance(lifeos_trailers);
    assert_eq!(parsed_lifeos.provenance_status, "trailer");
    let author_lifeos: Value =
        serde_json::from_str(parsed_lifeos.author_provenance_json.as_deref().unwrap()).unwrap();
    assert_eq!(author_lifeos["agent"], "codex");
    assert_eq!(author_lifeos["harness"], "codex");
    assert_eq!(author_lifeos["model"], "gpt-5");
    assert_eq!(author_lifeos["session"], "codex:worker-1");
    assert_eq!(author_lifeos["task"], "task_42");
    assert!(parsed_lifeos.integrator_provenance_json.is_none());

    let no_trailers = "fix(ci): plain human commit without trailers\n";
    let parsed_none = parse_commit_provenance(no_trailers);
    assert_eq!(parsed_none.provenance_status, "unknown");
    assert!(parsed_none.author_provenance_json.is_none());
    assert!(parsed_none.integrator_provenance_json.is_none());

    let subject_with_colon = "Author-Agent: not-a-trailer-because-single-line";
    let parsed_subject = parse_commit_provenance(subject_with_colon);
    assert_eq!(parsed_subject.provenance_status, "unknown");
    assert!(parsed_subject.author_provenance_json.is_none());

    let non_provenance_trailer = "chore: bump\n\nSigned-off-by: Mike <mike@example.com>\n";
    let parsed_signed = parse_commit_provenance(non_provenance_trailer);
    assert_eq!(parsed_signed.provenance_status, "unknown");
    assert!(parsed_signed.author_provenance_json.is_none());
}

#[test]
fn run_job_persists_diff_id_provenance_and_verdict_summary_in_sqlite() -> Result<()> {
    let f = Fixture::new("example")?;

    // Commit 1: includes full author + integrator Git trailers, no conveyor submission -> fallback diff_id `sha:<sha>`.
    fs::write(f.source.join("provenance.txt"), "v1\n")?;
    vcs::git(&f.source, &["add", "provenance.txt"])?;
    vcs::git(
        &f.source,
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "feat(ci): trailed commit",
            "-m",
            "Author-Agent: antigravity\nAuthor-Model: gemini-4-neon-high\nIntegrator-Agent: local-ci\nIntegrator-Model: none\nTask: init_f1f2a916f5\nProject: local-ci",
        ],
    )?;
    let sha1 = vcs::rev(&f.source, "HEAD")?;

    let (engine, job1) = gate_fixture(&f, "passed", 0)?;
    let dir1 = f.data.join("jobs").join(job1.job_id.to_string());
    engine.run_job(&job1, |_| run_gate(&dir1))?;

    struct SpanRow {
        diff_id: Option<String>,
        cpu_user_ms: Option<i64>,
        peak_rss_bytes: Option<i64>,
        cache_hits: Option<i64>,
        work_units_json: String,
        replay_token: Option<String>,
    }
    struct ReceiptRow {
        diff_id: Option<String>,
        author_provenance_json: Option<String>,
        integrator_provenance_json: Option<String>,
        provenance_status: Option<String>,
        verdict_blob_sha256: Option<String>,
        plane1_stage_summary_json: String,
        work_units_json: String,
    }

    let conn = rusqlite::Connection::open(crate::store::db_path(&f.data))?;
    let expected_fallback_diff_id = format!("sha:{sha1}");
    let span = conn.query_row(
        "SELECT diff_id, cpu_user_ms, peak_rss_bytes, cache_hits, work_units_json, replay_token
           FROM v1_delivery_stage_span
          WHERE span_id = ?1",
        rusqlite::params![format!("job-{}-verify", job1.job_id)],
        |r| {
            Ok(SpanRow {
                diff_id: r.get(0)?,
                cpu_user_ms: r.get(1)?,
                peak_rss_bytes: r.get(2)?,
                cache_hits: r.get(3)?,
                work_units_json: r.get(4)?,
                replay_token: r.get(5)?,
            })
        },
    )?;
    assert_eq!(
        span.diff_id.as_deref(),
        Some(expected_fallback_diff_id.as_str())
    );
    assert_eq!(span.cpu_user_ms, Some(6));
    assert_eq!(span.peak_rss_bytes, Some(8192));
    assert_eq!(span.cache_hits, Some(1));
    assert_eq!(span.replay_token.as_deref(), Some("bt1_example"));
    let span_wu: Value = serde_json::from_str(&span.work_units_json)?;
    assert_eq!(span_wu["sql_queries"], 1_000_000_000);
    assert_eq!(span_wu["max_reachable_tests"], 25);

    let rec = conn.query_row(
        "SELECT diff_id, author_provenance_json, integrator_provenance_json, provenance_status,
                verdict_blob_sha256, plane1_stage_summary_json, work_units_json
           FROM v1_ci_receipt
          WHERE job_id = ?1",
        rusqlite::params![job1.job_id as i64],
        |r| {
            Ok(ReceiptRow {
                diff_id: r.get(0)?,
                author_provenance_json: r.get(1)?,
                integrator_provenance_json: r.get(2)?,
                provenance_status: r.get(3)?,
                verdict_blob_sha256: r.get(4)?,
                plane1_stage_summary_json: r.get(5)?,
                work_units_json: r.get(6)?,
            })
        },
    )?;
    assert_eq!(
        rec.diff_id.as_deref(),
        Some(expected_fallback_diff_id.as_str())
    );
    assert_eq!(rec.provenance_status.as_deref(), Some("trailer"));
    assert!(rec
        .verdict_blob_sha256
        .as_deref()
        .is_some_and(|h| lower_hex(h, 64)));
    let author_val: Value = serde_json::from_str(rec.author_provenance_json.as_deref().unwrap())?;
    assert_eq!(author_val["agent"], "antigravity");
    assert_eq!(author_val["model"], "gemini-4-neon-high");
    assert_eq!(author_val["task"], "init_f1f2a916f5");
    assert_eq!(author_val["project"], "local-ci");
    let integrator_val: Value =
        serde_json::from_str(rec.integrator_provenance_json.as_deref().unwrap())?;
    assert_eq!(integrator_val["agent"], "local-ci");
    assert_eq!(integrator_val["model"], "none");
    let stage_summary: Value = serde_json::from_str(&rec.plane1_stage_summary_json)?;
    let stages = stage_summary.as_array().context("expected stage array")?;
    assert_eq!(stages.len(), 2);
    assert_eq!(stages[0]["stage_id"], "check");
    assert_eq!(stages[0]["wall_ms"], 5);
    assert_eq!(stages[0]["cpu_user_ms"], 6);
    assert_eq!(stages[0]["peak_rss_bytes"], 8192);
    assert_eq!(stages[0]["cache_hits"], 1);
    assert_eq!(stages[1]["stage_id"], "test");
    assert_eq!(stages[1]["wall_ms"], 5);
    let rec_wu: Value = serde_json::from_str(&rec.work_units_json)?;
    assert_eq!(rec_wu["sql_queries"], 1_000_000_000);

    // Commit 2: no trailers + registered conveyor submission -> submission_id used as diff_id, status == "unknown".
    fs::write(f.source.join("provenance.txt"), "v2\n")?;
    vcs::git(&f.source, &["add", "provenance.txt"])?;
    vcs::git(
        &f.source,
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-qm",
            "chore: commit without trailers",
        ],
    )?;
    let sub = engine.land_submit(&crate::land::LandSubmitArgs {
        repo: f.source.to_string_lossy().into_owned(),
        task: None,
        fixes_breaker: None,
        repair_of: None,
        intent_json: "{}".into(),
    })?;
    let submission_id = sub["submission"]["submission_id"]
        .as_str()
        .unwrap()
        .to_owned();

    f.publish(&engine, &f.query("main")?, false)?;
    let job2 = engine.claim(&f.name)?.context("missing second gate job")?;
    let dir2 = f.data.join("jobs").join(job2.job_id.to_string());
    engine.run_job(&job2, |_| run_gate(&dir2))?;

    let span2_diff_id: Option<String> = conn.query_row(
        "SELECT diff_id FROM v1_delivery_stage_span WHERE span_id = ?1",
        rusqlite::params![format!("job-{}-verify", job2.job_id)],
        |r| r.get(0),
    )?;
    assert_eq!(span2_diff_id.as_deref(), Some(submission_id.as_str()));

    let (rec2_diff_id, rec2_author, rec2_status): (Option<String>, Option<String>, Option<String>) =
        conn.query_row(
            "SELECT diff_id, author_provenance_json, provenance_status
               FROM v1_ci_receipt
              WHERE job_id = ?1",
            rusqlite::params![job2.job_id as i64],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
    assert_eq!(rec2_diff_id.as_deref(), Some(submission_id.as_str()));
    assert!(rec2_author.is_none());
    assert_eq!(rec2_status.as_deref(), Some("unknown"));
    Ok(())
}

#[test]
fn job_view_attaches_live_progress_while_active_and_omits_when_finished() -> Result<()> {
    let f = Fixture::new("example")?;
    let job = f.claim("main")?;
    let out = f.data.join("jobs").join(job.job_id.to_string()).join("out");
    fs::create_dir_all(&out)?;
    crate::live::write_step_progress(
        &out,
        &crate::live::StepProgress {
            job_id: job.job_id,
            step_index: 1,
            step_total: 2,
            command: "cargo test --release".into(),
            started_at_unix: crate::live::now_unix().saturating_sub(12),
            stage: Some("test".into()),
        },
    );

    let active_view = f.engine.job_view(&f.name, job.job_id)?;
    assert_eq!(active_view["state"], "active");
    assert_eq!(active_view["live"]["step_index"], 1);
    assert_eq!(active_view["live"]["step_total"], 2);
    assert_eq!(active_view["live"]["stage"], "test");
    assert_eq!(active_view["live"]["command"], "cargo test --release");

    f.engine.finish(&job, Ok(None))?;
    let done_view = f.engine.job_view(&f.name, job.job_id)?;
    assert_eq!(done_view["state"], "passed");
    assert!(done_view.get("live").is_none());
    Ok(())
}
mod preparation;
