pub mod break_glass;
pub mod config;
mod deploy;
mod direct;
pub mod engine;
pub mod gc;
pub mod hooks;
pub mod ipc;
pub mod land;
mod lifecycle;
pub mod live;
mod merge_tree;
mod observe;
mod push;
pub mod receipt;
mod runner;
pub mod store;
pub mod vcs;
pub mod verdict;
pub mod wt;

use anyhow::{ensure, Context, Result};
use clap::{Args, Parser, Subcommand};
use config::{atomic, default_source_root, home, Registry, Repo, RuntimeLayout, MAIN};
use engine::{Selector, State};
use ipc::{Client, Message};
use receipt::Scope;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

pub use direct::check_main;

#[derive(Parser)]
#[command(version, about = "Run and inspect isolated local CI")]
struct Cli {
    #[arg(long, global = true)]
    state_dir: Option<PathBuf>,
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[arg(
        long,
        global = true,
        help = "Write JSON to stdout. Direct checks send child output to stderr"
    )]
    json: bool,
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    #[command(about = direct::ABOUT)]
    Direct(direct::Check),
    /// Build an unsigned candidate tree without touching refs or a checkout
    MergeTree(merge_tree::MergeTree),
    /// Check an immutable queue candidate before landing
    Prepare {
        #[command(flatten)]
        request: engine::Prepare,
        #[arg(long)]
        no_wait: bool,
        #[arg(long, default_value = "1800", value_parser = duration)]
        timeout: Duration,
        #[arg(long, default_value = "4", value_parser = duration)]
        poll_interval: Duration,
    },
    /// Inspect an exact preparation attempt
    PrepareStatus(engine::Attempt),
    /// Cancel an exact queued or running preparation
    PrepareCancel(engine::Attempt),
    /// Inspect a job by repository and ID
    JobView {
        #[arg(long, default_value = ".")]
        repo: String,
        #[arg(long)]
        job_id: u64,
    },
    Run {
        #[command(flatten)]
        target: Target,
        #[arg(long)]
        retry: bool,
        #[arg(long)]
        no_wait: bool,
        #[command(flatten)]
        wait: Wait,
    },
    Watch {
        #[command(flatten)]
        target: Target,
        #[command(flatten)]
        wait: Wait,
    },
    Status(Target),
    Observe(observe::Observe),
    Escalate(hooks::Escalate),
    HookPostTool,
    HookStop {
        #[arg(long, default_value_t = 3)]
        max_blocks: u32,
        #[arg(long, default_value = "60", value_parser = duration)]
        appear_window: Duration,
    },
    #[command(about = "Check the installed coordinator and its data without starting any jobs")]
    Preflight {
        /// Also authenticate terminal receipts against the signing key and ledger
        #[arg(long)]
        receipts: bool,
    },
    /// Generate a new Ed25519 CI signing keypair without overwriting an existing key
    InitKey {
        #[arg(long)]
        etc: Option<PathBuf>,
    },
    /// Read-only audit of ledger history and every signed receipt on disk
    AuditHistory {
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long)]
        etc_dir: Option<PathBuf>,
        #[arg(long)]
        legacy_pubkey: Vec<PathBuf>,
    },
    Daemon {
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    Worker {
        job_id: u64,
    },
    #[command(hide = true)]
    WorkerSteps {
        job_id: u64,
        jobs: u64,
        request_digest: String,
    },
    #[command(name = "__scope-exec", hide = true)]
    ScopeExec {
        #[arg(long)]
        peak_out: PathBuf,
        #[arg(last = true, required = true)]
        command: Vec<std::ffi::OsString>,
    },
    Vcs(vcs::Vcs),
    Deploy(deploy::Deploy),
    Gc {
        #[arg(long, default_value = ".")]
        repo: String,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        max_total_bytes: Option<u64>,
        #[arg(long)]
        keep_newest_per_repo: Option<usize>,
    },
    Doctor(Doctor),
    EnsureRunner(Doctor),
    RegisterRepo(Register),
    /// Plane 1 conveyor-belt landing queue and ReleaseBreaker controls
    Land(land::Land),
    /// Plane 2 release lifecycle controls (status, cancel, rollback)
    Release(land::ReleaseCmd),
    /// Manage isolated worktrees and paired NVMe build-target leases
    Wt(wt::Wt),
    /// Export canonical SQL view and state-machine contract artifacts
    Contract(ContractCmd),
    /// Stream NDJSON outbox events over AF_UNIX push bus (zero polling)
    Subscribe {
        #[arg(long, default_value_t = 0)]
        since_seq: u64,
        #[arg(long)]
        include_ephemeral: bool,
    },
    /// Wait for the next outbox event batch over AF_UNIX push bus
    WaitEvents {
        #[arg(long, default_value_t = 0)]
        since_seq: u64,
        #[arg(long, default_value_t = 30_000)]
        timeout_ms: u64,
        #[arg(long)]
        include_ephemeral: bool,
    },
    /// Reconcile registered repos' refs/heads/main against verified receipts and break-glass exceptions
    ReconcileRefs {
        #[arg(long)]
        repo: Option<String>,
    },
    /// Opt-in online divergence probe via `git ls-remote origin refs/heads/main`
    ProbeRemote {
        #[arg(long, default_value = ".")]
        repo: String,
        #[arg(long, default_value = "origin")]
        remote: String,
    },
    /// Verify Plane 2 release authorization (passed Landed receipt OR unexpired exact-SHA V-04-BREAK-GLASS)
    VerifyRelease {
        #[arg(long, default_value = ".")]
        repo: String,
        #[arg(long)]
        sha: String,
    },
    /// Operator-initiated-only break-glass pull-cord (polkitd desktop / WebAuthn mobile)
    BreakGlass(break_glass::BreakGlass),
}

#[derive(Args)]
struct ContractCmd {
    #[command(subcommand)]
    action: ContractAction,
}

#[derive(Subcommand)]
enum ContractAction {
    /// Export local-ci-views.v1.sql and local-ci-machines.v1.json
    Export {
        #[arg(long)]
        out_dir: PathBuf,
    },
}

#[derive(Args)]
struct Doctor {
    #[arg(long, default_value = ".")]
    repo: String,
    #[arg(long)]
    all: bool,
    #[arg(long)]
    dry_run: bool,
}

#[derive(Args)]
struct Register {
    #[arg(long)]
    repo: String,
    #[arg(long)]
    path: Option<PathBuf>,
    #[arg(long)]
    github: Option<String>,
    #[arg(long)]
    max_bytes: Option<u64>,
    #[arg(long)]
    source_root: Option<PathBuf>,
    #[arg(long)]
    dry_run: bool,
    #[arg(last = true)]
    check: Vec<String>,
}

#[derive(Args)]
pub struct Target {
    #[arg(long, default_value = ".")]
    repo: String,
    #[arg(long)]
    sha: Option<String>,
    #[arg(long = "ref")]
    git_ref: Option<String>,
    #[arg(long)]
    prior_sha: Option<String>,
    #[arg(long, value_enum)]
    scope: Option<Scope>,
}

fn duration(s: &str) -> Result<Duration, String> {
    let n = s.parse::<f64>().map_err(|e| e.to_string())?;
    Duration::try_from_secs_f64(n).map_err(|e| e.to_string())
}

#[derive(Args)]
struct Wait {
    #[arg(long, default_value = "600", value_parser = duration)]
    timeout: Duration,
    #[arg(long, default_value = "30", value_parser = duration)]
    appear_timeout: Duration,
    #[arg(long, default_value = "4", value_parser = duration)]
    poll_interval: Duration,
    #[arg(long, default_value = "15", value_parser = duration)]
    progress_interval: Duration,
    #[arg(long, default_value = "120", value_parser = duration)]
    stall_warn: Duration,
}

impl Target {
    fn resolve<'a>(&self, cfg: &'a Registry) -> Result<(Selector, &'a Repo)> {
        let (name, repo) = cfg.resolve(&self.repo)?;
        let path = if self.repo == name {
            repo.path.as_path()
        } else {
            Path::new(&self.repo)
        };
        let git_ref = match &self.git_ref {
            Some(reference) => reference.clone(),
            None if self.scope == Some(Scope::Landed)
                || (self.repo == name && self.scope != Some(Scope::Review)) =>
            {
                MAIN.to_owned()
            }
            None => vcs::head_ref(path)?,
        };
        vcs::check_ref(&git_ref)?;
        let sha = match &self.sha {
            Some(sha) => {
                ensure!(
                    receipt::lower_hex(sha, 40),
                    "expected a lowercase full commit SHA"
                );
                sha.clone()
            }
            None => vcs::rev(path, &git_ref)?,
        };
        let scope = self.scope.unwrap_or(if git_ref == MAIN {
            Scope::Landed
        } else {
            Scope::Review
        });
        ensure!(
            scope != Scope::Landed || git_ref == MAIN,
            "landed CI requires refs/heads/main"
        );
        if let Some(prior) = &self.prior_sha {
            ensure!(receipt::lower_hex(prior, 40), "expected a full prior SHA");
        }
        Ok((
            Selector {
                repo: name.into(),
                scope,
                git_ref,
                sha: Some(sha),
                prior_sha: self.prior_sha.clone(),
            },
            repo,
        ))
    }
}

fn state_label(state: Option<State>) -> &'static str {
    match state {
        Some(State::Queued) => "queued",
        Some(State::Running) => "running",
        Some(State::Passed) => "passed",
        Some(State::Failed) => "failed",
        Some(State::Superseded) => "superseded",
        None => "no_runs",
    }
}

fn watch(client: &Client, q: Selector, wait: Option<&Wait>, sync: bool) -> Result<(Value, bool)> {
    let started = Instant::now();
    let data_dir = RuntimeLayout::resolve().ok().map(|l| l.data);
    let mut tracker = live::StallTracker::new(started);
    let mut emit_cpu_delta_ms = 0u64;
    loop {
        let proof = client.lookup(&q)?;
        let state = proof.as_ref().map(|p| p.job.state);
        let snap = proof
            .as_ref()
            .filter(|p| p.job.state.active())
            .and_then(|p| {
                data_dir
                    .as_deref()
                    .and_then(|data| live::snapshot(data, p.job.job_id))
            });
        if let Some(w) = wait {
            ensure!(!w.poll_interval.is_zero(), "poll interval must be positive");
            let mut limit = w.timeout;
            if state.is_none() {
                limit = limit.min(w.appear_timeout);
            }
            if state.is_none_or(State::active) && started.elapsed() < limit {
                let now = Instant::now();
                let delta = tracker.observe(now, state, snap.as_ref());
                emit_cpu_delta_ms = emit_cpu_delta_ms.saturating_add(delta.cpu_delta_ms);
                if tracker.should_emit(now, w.progress_interval, &delta) {
                    let emit_delta = live::ObserveDelta {
                        cpu_delta_ms: emit_cpu_delta_ms,
                        ..delta
                    };
                    let elapsed_secs = snap
                        .as_ref()
                        .and_then(|s| s.elapsed_secs)
                        .unwrap_or_else(|| started.elapsed().as_secs());
                    eprintln!(
                        "{}",
                        live::format_watch_line(
                            proof.as_ref().map(|p| p.job.job_id),
                            state_label(state),
                            elapsed_secs,
                            snap.as_ref(),
                            &emit_delta,
                            w.stall_warn.as_secs(),
                        )
                    );
                    tracker.mark_emitted(now);
                    emit_cpu_delta_ms = 0;
                }
                std::thread::sleep(w.poll_interval.min(limit.saturating_sub(started.elapsed())));
                continue;
            }
            if tracker.last_emit_at.is_some() && !w.progress_interval.is_zero() {
                let now = Instant::now();
                let delta = tracker.observe(now, state, snap.as_ref());
                emit_cpu_delta_ms = emit_cpu_delta_ms.saturating_add(delta.cpu_delta_ms);
                let emit_delta = live::ObserveDelta {
                    cpu_delta_ms: emit_cpu_delta_ms,
                    ..delta
                };
                let elapsed_secs = snap
                    .as_ref()
                    .and_then(|s| s.elapsed_secs)
                    .unwrap_or_else(|| started.elapsed().as_secs());
                eprintln!(
                    "{}",
                    live::format_watch_line(
                        proof.as_ref().map(|p| p.job.job_id),
                        state_label(state),
                        elapsed_secs,
                        snap.as_ref(),
                        &emit_delta,
                        w.stall_warn.as_secs(),
                    )
                );
            }
        }
        let ok = state == Some(State::Passed);
        let mut value = if let Some(p) = proof {
            let mut val = json!({
                "ok": ok,
                "target": q,
                "state": p.job.state,
                "reason": p.job.reason,
                "run_id": p.job.identity.run_id,
                "attempt": p.job.identity.attempt,
                "job_id": p.job.job_id,
                "runs": [p.job],
                "receipt": p.receipt,
                "unit": runner::unit(p.job.job_id)
            });
            if let Some(live_snap) = snap {
                val["live"] = json!(live_snap);
            }
            val
        } else {
            json!({
                "ok": false,
                "target": q,
                "state": "no_runs",
                "reason": "No matching CI evidence",
                "runs": []
            })
        };
        if ok && sync {
            if let Some(msg) =
                lifecycle::post_green_lifecycle_sync(std::slice::from_ref(&q), "default")
            {
                value["lifecycle_reminder"] = json!(msg);
            }
            if lifecycle::trigger_post_merge_scratch_gc(&q) {
                value["scratch_gc_triggered"] = json!(true);
            }
        }
        return Ok((value, ok));
    }
}

fn register(path: &Path, opts: Register) -> Result<Value> {
    let source_root = match opts.source_root.clone() {
        Some(root) => root,
        None => default_source_root()?,
    };
    register_in(path, opts, &source_root)
}

fn register_in(path: &Path, opts: Register, source_root: &Path) -> Result<Value> {
    let raw = opts.path.unwrap_or_else(|| PathBuf::from(&opts.repo));
    let root = raw.canonicalize()?;
    let name = if opts.repo == raw.to_string_lossy() {
        root.file_name()
            .and_then(|n| n.to_str())
            .context("repository name")?
            .to_owned()
    } else {
        opts.repo
    };
    config::slug(&name)?;
    let parent = path.parent().context("configuration parent")?;
    let _guard = if opts.dry_run {
        None
    } else {
        fs::create_dir_all(parent)?;
        let dir = fs::File::open(parent)?;
        dir.lock()?;
        Some(dir)
    };
    let mut cfg = if path.try_exists()? {
        Registry::read(path)?
    } else {
        Registry::default()
    };
    let repo = Repo {
        path: root,
        github: opts.github,
        max_bytes: opts.max_bytes,
        check: opts.check,
        review: vec![],
        steps: vec![],
        review_steps: vec![],
        workflow: None,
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
        integrator_cmd: vec![],
        repair_cmd: vec![],
        alert_cmd: vec![],
    };
    if let Some(existing) = cfg.repos.get(&name) {
        ensure!(
            existing.path == repo.path,
            "repository name already registered at a different path"
        );
    } else {
        ensure!(
            !cfg.repos.values().any(|entry| entry.path == repo.path),
            "checkout already registered"
        );
        cfg.repos.insert(name.clone(), repo);
    }
    cfg.validate()?;
    cfg.check_sources(source_root)?;
    vcs::rev(&cfg.repo(&name)?.path, MAIN)?;
    let bytes = toml::to_string_pretty(&cfg)?;
    if !opts.dry_run {
        atomic(path, bytes.as_bytes(), 0o600)?;
    }
    Ok(json!({
        "repo": name,
        "path": path,
        "config": cfg,
        "dry_run": opts.dry_run,
        "root_install_required": true
    }))
}

fn resolve_cli_repo(raw: &str) -> String {
    let path = Path::new(raw);
    if path.exists() {
        if let Ok(canon) = path.canonicalize() {
            return canon.to_string_lossy().into_owned();
        }
        if !path.is_absolute() {
            if let Ok(cwd) = std::env::current_dir() {
                return cwd.join(path).to_string_lossy().into_owned();
            }
        }
    }
    raw.to_owned()
}

fn preparation_reply(value: Value) -> Result<(Value, bool)> {
    let ok = value["ok"]
        .as_bool()
        .context("invalid preparation response")?;
    Ok((value, ok))
}

fn execute(cli: Cli, client: &Client) -> Result<(Value, bool)> {
    match cli.action {
        Action::Preflight { receipts } => {
            ensure!(
                cli.config.is_none() && cli.state_dir.is_none(),
                "preflight checks the installed configuration and state only"
            );
            return Ok((engine::Engine::preflight(receipts)?, true));
        }
        Action::InitKey { etc } => {
            let dir = match etc {
                Some(path) => path,
                None => RuntimeLayout::resolve()?.etc,
            };
            return Ok((receipt::init_key(&dir)?, true));
        }
        Action::AuditHistory {
            data_dir,
            etc_dir,
            legacy_pubkey,
        } => {
            let layout = RuntimeLayout::resolve()?;
            let data = data_dir.unwrap_or(layout.data);
            let etc = etc_dir.unwrap_or(layout.etc);
            return engine::Engine::audit_history(&data, &etc, &legacy_pubkey);
        }
        Action::Daemon { socket } => {
            ipc::daemon(socket.as_deref())?;
            return Ok((Value::Null, true));
        }
        Action::WorkerSteps {
            job_id,
            jobs,
            ref request_digest,
        } => {
            runner::worker_steps(job_id, jobs, request_digest)?;
            return Ok((Value::Null, true));
        }
        Action::Worker { job_id } => {
            runner::worker(job_id)?;
            return Ok((Value::Null, true));
        }
        Action::MergeTree(opts) => return opts.run(),
        Action::Contract(cmd) => match cmd.action {
            ContractAction::Export { out_dir } => {
                let exported = store::export_contract(&out_dir)?;
                return Ok((serde_json::to_value(exported)?, true));
            }
        },
        Action::Subscribe {
            since_seq,
            include_ephemeral,
        } => {
            use std::io::BufRead;
            let (handshake, mut reader) = client.subscribe(since_seq, include_ephemeral)?;
            println!("{handshake}");
            let mut buf = String::new();
            loop {
                buf.clear();
                let n = reader.read_line(&mut buf)?;
                if n == 0 {
                    break;
                }
                print!("{buf}");
            }
            return Ok((Value::Null, true));
        }
        Action::WaitEvents {
            since_seq,
            timeout_ms,
            include_ephemeral,
        } => {
            let reply = client.wait_events(since_seq, timeout_ms, include_ephemeral)?;
            return Ok((reply, true));
        }
        Action::ProbeRemote { repo, remote } => {
            let repo_path = PathBuf::from(&repo);
            if repo_path.exists() {
                return vcs::probe_remote(&repo_path, &remote);
            }
            let config_path = match &cli.config {
                Some(p) => p.clone(),
                None => RuntimeLayout::resolve()
                    .map(|l| l.etc.join("repos.toml"))
                    .unwrap_or_else(|_| PathBuf::from(config::ETC).join("repos.toml")),
            };
            let cfg = Registry::read(&config_path)?;
            let (_, entry) = cfg.resolve(&repo)?;
            return vcs::probe_remote(&entry.path, &remote);
        }
        _ => {}
    }
    let config = match cli.config {
        Some(p) => p,
        None => RuntimeLayout::resolve()
            .map(|l| l.etc.join("repos.toml"))
            .unwrap_or_else(|_| PathBuf::from(config::ETC).join("repos.toml")),
    };
    let dir = match cli.state_dir {
        Some(p) => p,
        None => home()?.join(".local/state/local-ci"),
    };
    match cli.action {
        Action::HookPostTool => {
            let input = serde_json::from_reader(std::io::stdin().lock())?;
            return Ok((hooks::post(&input, &dir, &config, client)?, true));
        }
        Action::HookStop {
            max_blocks,
            appear_window,
        } => {
            let input = serde_json::from_reader(std::io::stdin().lock())?;
            return Ok((
                hooks::stop(&input, &dir, client, max_blocks, appear_window)?,
                true,
            ));
        }
        Action::RegisterRepo(opts) => return Ok((register(&config, opts)?, true)),
        _ => {}
    }
    let cfg = Registry::read(&config)?;
    let names = |repo: &str, all: bool| -> Result<Vec<String>> {
        if all {
            ensure!(!cfg.repos.is_empty(), "empty registry");
            Ok(cfg.repos.keys().cloned().collect())
        } else {
            Ok(vec![cfg.resolve(repo)?.0.into()])
        }
    };
    let response = match cli.action {
        Action::Direct(_)
        | Action::Preflight { .. }
        | Action::InitKey { .. }
        | Action::AuditHistory { .. }
        | Action::Daemon { .. }
        | Action::Worker { .. }
        | Action::WorkerSteps { .. }
        | Action::ScopeExec { .. }
        | Action::HookPostTool
        | Action::HookStop { .. }
        | Action::RegisterRepo(_)
        | Action::MergeTree(_)
        | Action::Contract(_)
        | Action::Subscribe { .. }
        | Action::WaitEvents { .. }
        | Action::ProbeRemote { .. } => unreachable!(),
        Action::ReconcileRefs { repo } => {
            let resolved = match repo {
                Some(raw) => Some(cfg.resolve(&raw)?.0.to_owned()),
                None => None,
            };
            let reply = client.call(Message::ReconcileRefs { repo: resolved })?;
            let ok = reply["ok"].as_bool().unwrap_or(false);
            return Ok((reply, ok));
        }
        Action::VerifyRelease { repo, sha } => {
            let repo_name = cfg.resolve(&repo)?.0.to_owned();
            client.call(Message::VerifyRelease {
                repo: repo_name,
                sha,
            })?
        }
        Action::BreakGlass(cmd) => match cmd.action {
            break_glass::BreakGlassAction::Desktop(mut args) => {
                args.repo = resolve_cli_repo(&args.repo);
                args.repo = cfg.resolve(&args.repo)?.0.to_owned();
                client.call(Message::BreakGlassDesktop(args))?
            }
            break_glass::BreakGlassAction::Challenge(mut args) => {
                args.repo = resolve_cli_repo(&args.repo);
                args.repo = cfg.resolve(&args.repo)?.0.to_owned();
                client.call(Message::BreakGlassChallenge(args))?
            }
            break_glass::BreakGlassAction::Verify(args) => {
                let assertion = break_glass::parse_assertion_arg(&args.assertion)?;
                client.call(Message::BreakGlassVerify {
                    challenge_id: args.challenge_id,
                    assertion,
                })?
            }
            break_glass::BreakGlassAction::List(mut args) => {
                if let Some(raw) = args.repo.as_deref().map(resolve_cli_repo) {
                    args.repo = Some(cfg.resolve(&raw)?.0.to_owned());
                }
                if client.is_reachable() {
                    client.call(Message::BreakGlassList(args))?
                } else {
                    let data_dir = RuntimeLayout::resolve()?.data;
                    let db_file = store::db_path(&data_dir);
                    let ro = store::StoreReadOnly::open_if_exists(&db_file)?;
                    break_glass::list_exceptions_ro(
                        ro.as_ref(),
                        args.repo.as_deref(),
                        args.sha.as_deref(),
                        args.active_only,
                    )?
                }
            }
        },
        Action::Land(cmd) => {
            let data_dir = RuntimeLayout::resolve()?.data;
            let db_file = store::db_path(&data_dir);
            match cmd.action {
                land::LandAction::Submit(mut args) => {
                    args.repo = resolve_cli_repo(&args.repo);
                    if client.is_reachable() {
                        client.call(Message::LandSubmit(args))?
                    } else {
                        let st = store::Store::open(&db_file)?;
                        land::submit(&st, None, &cfg, &args)?
                    }
                }
                land::LandAction::Cancel(args) => {
                    if client.is_reachable() {
                        client.call(Message::LandCancel(args))?
                    } else {
                        let st = store::Store::open(&db_file)?;
                        land::cancel(&st, None, &args)?
                    }
                }
                land::LandAction::Status(args) => {
                    let repo_name = match args.repo.as_deref().map(resolve_cli_repo) {
                        Some(raw) => Some(cfg.resolve(&raw)?.0.to_owned()),
                        None => None,
                    };
                    if client.is_reachable() {
                        client.call(Message::LandStatus { repo: repo_name })?
                    } else {
                        let ro = store::StoreReadOnly::open_if_exists(&db_file)?;
                        land::status_ro(ro.as_ref(), repo_name.as_deref())?
                    }
                }
                land::LandAction::Pause(mut args) => {
                    args.repo = resolve_cli_repo(&args.repo);
                    let repo_name = cfg.resolve(&args.repo)?.0.to_owned();
                    if client.is_reachable() {
                        client.call(Message::LandPause {
                            repo: repo_name,
                            reason: args.reason,
                        })?
                    } else {
                        let st = store::Store::open(&db_file)?;
                        land::pause(&st, None, &repo_name, args.reason.as_deref())?
                    }
                }
                land::LandAction::Resume(mut args) => {
                    args.repo = resolve_cli_repo(&args.repo);
                    let repo_name = cfg.resolve(&args.repo)?.0.to_owned();
                    if client.is_reachable() {
                        client.call(Message::LandResume { repo: repo_name })?
                    } else {
                        let st = store::Store::open(&db_file)?;
                        land::resume(&st, None, &repo_name)?
                    }
                }
                land::LandAction::Breaker(bcmd) => match bcmd.action {
                    land::BreakerAction::Trip(mut args) => {
                        args.repo = resolve_cli_repo(&args.repo);
                        let repo_name = cfg.resolve(&args.repo)?.0.to_owned();
                        args.repo = repo_name.clone();
                        if client.is_reachable() {
                            client.call(Message::BreakerTrip(args))?
                        } else {
                            let st = store::Store::open(&db_file)?;
                            land::trip_breaker(
                                &st,
                                None,
                                &repo_name,
                                &args.culprit_sha,
                                &args.footprint,
                                &args.reason,
                            )?
                        }
                    }
                    land::BreakerAction::List(args) => {
                        let repo_name = match args.repo.as_deref().map(resolve_cli_repo) {
                            Some(raw) => Some(cfg.resolve(&raw)?.0.to_owned()),
                            None => None,
                        };
                        let active_only = !args.all;
                        if client.is_reachable() {
                            client.call(Message::BreakerList {
                                repo: repo_name,
                                active_only,
                            })?
                        } else {
                            let ro = store::StoreReadOnly::open_if_exists(&db_file)?;
                            land::list_breakers_ro(ro.as_ref(), repo_name.as_deref(), active_only)?
                        }
                    }
                },
                land::LandAction::PruneRing => {
                    let st = store::Store::open(&db_file)?;
                    serde_json::to_value(st.prune_ring_30d(config::now_ms())?)?
                }
            }
        }
        Action::Release(cmd) => {
            let data_dir = RuntimeLayout::resolve()?.data;
            let db_file = store::db_path(&data_dir);
            match cmd.action {
                land::ReleaseAction::Status(mut args) => {
                    if let Some(raw) = args.repo.as_deref().map(resolve_cli_repo) {
                        args.repo = Some(cfg.resolve(&raw)?.0.to_owned());
                    }
                    if client.is_reachable() {
                        client.call(Message::ReleaseStatus(args))?
                    } else {
                        let ro = store::StoreReadOnly::open_if_exists(&db_file)?;
                        land::release_status_ro(
                            ro.as_ref(),
                            args.repo.as_deref(),
                            args.release_id.as_deref(),
                        )?
                    }
                }
                land::ReleaseAction::Cancel(mut args) => {
                    if let Some(raw) = args.repo.as_deref().map(resolve_cli_repo) {
                        args.repo = Some(cfg.resolve(&raw)?.0.to_owned());
                    }
                    if client.is_reachable() {
                        client.call(Message::ReleaseCancel(args))?
                    } else {
                        let st = store::Store::open(&db_file)?;
                        land::release_cancel(&st, None, &args)?
                    }
                }
                land::ReleaseAction::Rollback(mut args) => {
                    if let Some(raw) = args.repo.as_deref().map(resolve_cli_repo) {
                        args.repo = Some(cfg.resolve(&raw)?.0.to_owned());
                    }
                    if client.is_reachable() {
                        client.call(Message::ReleaseRollback(args))?
                    } else {
                        let st = store::Store::open(&db_file)?;
                        land::release_rollback(&st, None, &cfg, &args)?
                    }
                }
            }
        }
        Action::Wt(cmd) => {
            let data_dir = RuntimeLayout::resolve()?.data;
            let db_file = store::db_path(&data_dir);
            match cmd.action {
                wt::WtAction::New(mut args) => {
                    args.repo = resolve_cli_repo(&args.repo);
                    let st = store::Store::open(&db_file)?;
                    wt::create(&st, None, &cfg, &args)?
                }
                wt::WtAction::List(args) => {
                    let repo_name = match args.repo.as_deref().map(resolve_cli_repo) {
                        Some(raw) => Some(cfg.resolve(&raw)?.0.to_owned()),
                        None => None,
                    };
                    let ro = store::StoreReadOnly::open_if_exists(&db_file)?;
                    wt::list_ro(ro.as_ref(), repo_name.as_deref())?
                }
                wt::WtAction::Rm(mut args) => {
                    args.repo = resolve_cli_repo(&args.repo);
                    let st = store::Store::open(&db_file)?;
                    wt::remove(&st, None, &cfg, &args)?
                }
                wt::WtAction::Gc(mut args) => {
                    args.repo = args.repo.as_deref().map(resolve_cli_repo);
                    let st = store::Store::open(&db_file)?;
                    wt::gc(&st, None, &cfg, &args)?
                }
            }
        }
        Action::Prepare {
            mut request,
            no_wait,
            timeout,
            poll_interval,
        } => {
            ensure!(
                no_wait || !poll_interval.is_zero(),
                "poll interval must be positive"
            );
            request.repo = cfg.resolve(&request.repo)?.0.into();
            let start = Instant::now();
            let mut value = client.call(Message::Prepare(request.clone()))?;
            let query = engine::Attempt {
                repo: request.repo,
                job_id: value["job_id"]
                    .as_u64()
                    .context("missing preparation job")?,
                request_key: request.request_key,
                candidate: Some(request.candidate),
                base: Some(request.base),
            };
            while !no_wait && value["state"] == "active" {
                let remaining = timeout.saturating_sub(start.elapsed());
                ensure!(
                    !remaining.is_zero(),
                    "preparation is still active, resume job {}",
                    query.job_id
                );
                std::thread::sleep(poll_interval.min(remaining));
                value = client.call(Message::PrepareStatus(query.clone()))?;
            }
            return preparation_reply(value);
        }
        Action::PrepareStatus(mut query) => {
            query.repo = cfg.resolve(&query.repo)?.0.into();
            return preparation_reply(client.call(Message::PrepareStatus(query))?);
        }
        Action::PrepareCancel(mut query) => {
            query.repo = cfg.resolve(&query.repo)?.0.into();
            return preparation_reply(client.call(Message::PrepareCancel(query))?);
        }
        Action::JobView { repo, job_id } => client.call(Message::JobView {
            repo: cfg.resolve(&repo)?.0.into(),
            job_id,
        })?,
        Action::Run {
            target,
            retry,
            no_wait,
            wait,
        } => {
            let (query, _) = target.resolve(&cfg)?;
            let job = client.run(query.clone(), retry)?;
            if !no_wait {
                return watch(client, query, Some(&wait), false);
            }
            let accepted = job.state.active() || job.state == State::Passed;
            return Ok((json!({"accepted": accepted, "job": job}), accepted));
        }
        Action::Watch { target, wait } => {
            let (query, _) = target.resolve(&cfg)?;
            client.admit_main(&query)?;
            return watch(client, query, Some(&wait), true);
        }
        Action::Status(target) => return watch(client, target.resolve(&cfg)?.0, None, false),
        Action::Observe(opts) => {
            let (query, repo) = opts.target.resolve(&cfg)?;
            return Ok(observe::run(&opts, client, repo, &query));
        }
        Action::Escalate(opts) => {
            let (q, repo) = opts.target.resolve(&cfg)?;
            let proof = client.lookup(&q)?.context("no run to escalate")?;
            hooks::escalate(&opts, &dir, &repo.path, &proof.job)?
        }
        Action::Deploy(opts) => {
            let (q, repo) = opts.target.resolve(&cfg)?;
            deploy::run(client, repo, &q, &opts)?
        }
        Action::Vcs(opts) => {
            let (name, repo) = cfg.resolve(&opts.repo)?;
            let out = vcs::run(client, &opts, name, repo)?;
            let success = !matches!(out["state"].as_str(), Some("behind" | "diverged"));
            return Ok((out, success));
        }
        Action::Gc {
            repo,
            dry_run,
            all,
            max_total_bytes,
            keep_newest_per_repo,
        } => {
            if all && (max_total_bytes.is_some() || keep_newest_per_repo.is_some()) {
                client.call(Message::GcAll {
                    dry_run,
                    max_total_bytes,
                    keep_newest_per_repo,
                })?
            } else {
                let mut out = serde_json::Map::new();
                for repo in names(&repo, all)? {
                    out.insert(
                        repo.clone(),
                        client.call(Message::Gc {
                            repo,
                            dry_run,
                            max_bytes: max_total_bytes,
                            keep_newest: keep_newest_per_repo,
                        })?,
                    );
                }
                Value::Object(out)
            }
        }
        Action::Doctor(opts) | Action::EnsureRunner(opts) => {
            let mut out = serde_json::Map::new();
            for repo in names(&opts.repo, opts.all)? {
                out.insert(
                    repo.clone(),
                    client.call(Message::Doctor { repo, sha: None })?,
                );
            }
            Value::Object(out)
        }
    };
    Ok((response, true))
}

pub fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Action::Direct(check) = cli.action {
        return check.run(cli.json);
    }
    if let Action::ScopeExec { peak_out, command } = cli.action {
        return runner::scope_exec(&peak_out, &command);
    }
    let json = cli.json || matches!(cli.action, Action::HookPostTool | Action::HookStop { .. });
    match execute(cli, &Client::system()) {
        Ok((val, success)) => {
            if !val.is_null() {
                if json {
                    println!("{val}");
                } else {
                    println!("{val:#}");
                }
            }
            if success {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(e) => {
            if json {
                println!("{}", json!({"error": format!("{e:#}")}));
            } else {
                eprintln!("local-ci: {e:#}");
            }
            ExitCode::from(e.downcast_ref::<verdict::Outcome>().map_or(2, |v| v.exit()))
        }
    }
}

#[cfg(test)]
mod watch_cli_tests {
    use super::*;

    #[test]
    fn watch_flags_preserve_defaults_and_accept_overrides() {
        let cli = Cli::try_parse_from([
            "local-ci",
            "watch",
            "--repo",
            ".",
            "--timeout",
            "1800",
            "--json",
        ])
        .expect("default watch args parse");
        assert!(cli.json);
        match cli.action {
            Action::Watch { wait, .. } => {
                assert_eq!(wait.timeout, Duration::from_secs(1800));
                assert_eq!(wait.progress_interval, Duration::from_secs(15));
                assert_eq!(wait.stall_warn, Duration::from_secs(120));
            }
            _ => panic!("expected Watch action"),
        }

        let custom = Cli::try_parse_from([
            "local-ci",
            "watch",
            "--repo",
            ".",
            "--progress-interval",
            "0",
            "--stall-warn",
            "60",
        ])
        .expect("custom watch args parse");
        match custom.action {
            Action::Watch { wait, .. } => {
                assert_eq!(wait.progress_interval, Duration::ZERO);
                assert_eq!(wait.stall_warn, Duration::from_secs(60));
            }
            _ => panic!("expected Watch action"),
        }
    }

    #[test]
    fn resolve_cli_repo_canonicalizes_existing_paths_and_preserves_slugs() {
        let cwd = std::env::current_dir()
            .expect("current_dir")
            .canonicalize()
            .expect("canonicalize cwd");
        assert_eq!(resolve_cli_repo("."), cwd.to_string_lossy());

        let tmp = tempfile::tempdir().expect("tempdir");
        let nested = tmp.path().join("worktree/sub");
        fs::create_dir_all(&nested).expect("create nested");
        let dotted = nested.join("..");
        let expected = tmp.path().join("worktree").canonicalize().expect("canon");
        assert_eq!(
            resolve_cli_repo(&dotted.to_string_lossy()),
            expected.to_string_lossy()
        );

        assert_eq!(
            resolve_cli_repo("personal--lifeos-blood"),
            "personal--lifeos-blood"
        );
    }

    #[test]
    fn scope_exec_cli_preserves_trailing_bwrap_args_and_global_looking_flags() {
        let cli = Cli::try_parse_from([
            "local-ci",
            "__scope-exec",
            "--peak-out",
            "/tmp/scope-peak-0.txt",
            "--",
            "/usr/bin/bwrap",
            "--clearenv",
            "--setenv",
            "FOO",
            "bar",
            "--",
            "/usr/bin/echo",
            "--json",
            "--config",
            "not-a-flag",
        ])
        .expect("__scope-exec args parse");
        match cli.action {
            Action::ScopeExec { peak_out, command } => {
                assert_eq!(peak_out, PathBuf::from("/tmp/scope-peak-0.txt"));
                let strings: Vec<String> = command
                    .into_iter()
                    .map(|s| s.to_string_lossy().into_owned())
                    .collect();
                assert_eq!(
                    strings,
                    vec![
                        "/usr/bin/bwrap",
                        "--clearenv",
                        "--setenv",
                        "FOO",
                        "bar",
                        "--",
                        "/usr/bin/echo",
                        "--json",
                        "--config",
                        "not-a-flag",
                    ]
                );
            }
            _ => panic!("expected ScopeExec action"),
        }
    }
}
