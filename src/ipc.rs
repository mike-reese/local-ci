use crate::config::{hash_file, RuntimeLayout, TrustMode, SOCKET};
use crate::engine::{Attempt, Engine, Job, Prepare, Proof, Publication, Selector};
use crate::{break_glass, gc, land, store, vcs};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub(crate) const FRAME_BYTES: u64 = 1024 * 1024;

fn default_wait_timeout_ms() -> u64 {
    30_000
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Message {
    Prepare(Prepare),
    PrepareStatus(Attempt),
    PrepareCancel(Attempt),
    JobView {
        repo: String,
        job_id: u64,
    },
    Status {
        repo: String,
    },
    Lookup {
        query: Selector,
    },
    Submit {
        query: Selector,
        retry: bool,
    },
    AdmitMain {
        query: Selector,
    },
    BootstrapMain {
        repo: String,
        before: String,
        after: String,
    },
    RecordLanding {
        repo: String,
        before: String,
        after: String,
    },
    Mirror {
        repo: String,
    },
    Verify {
        repo: String,
    },
    Bundle {
        repo: String,
    },
    Gc {
        repo: String,
        dry_run: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        keep_newest: Option<usize>,
    },
    GcAll {
        dry_run: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_total_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        keep_newest_per_repo: Option<usize>,
    },
    Doctor {
        repo: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sha: Option<String>,
    },
    Subscribe {
        #[serde(default)]
        since_seq: u64,
        #[serde(default)]
        include_ephemeral: bool,
    },
    Wait {
        #[serde(default)]
        since_seq: u64,
        #[serde(default = "default_wait_timeout_ms")]
        timeout_ms: u64,
        #[serde(default)]
        include_ephemeral: bool,
    },
    LandSubmit(land::LandSubmitArgs),
    LandCancel(land::LandCancelArgs),
    LandStatus {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repo: Option<String>,
    },
    LandPause {
        repo: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    LandResume {
        repo: String,
    },
    BreakerTrip(land::BreakerTripArgs),
    BreakerList {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repo: Option<String>,
        #[serde(default)]
        active_only: bool,
    },
    ReconcileRefs {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repo: Option<String>,
    },
    VerifyRelease {
        repo: String,
        sha: String,
    },
    BreakGlassDesktop(break_glass::BreakGlassDesktopArgs),
    BreakGlassChallenge(break_glass::BreakGlassChallengeArgs),
    BreakGlassVerify {
        challenge_id: String,
        assertion: break_glass::WebAuthnAssertion,
    },
    BreakGlassList(break_glass::BreakGlassListArgs),
}

fn authenticate(stream: &UnixStream, allowed: u32) -> Result<()> {
    let peer = rustix::net::sockopt::socket_peercred(stream)?;
    ensure!(peer.uid.as_raw() == allowed, "unauthorized socket peer");
    Ok(())
}

fn line(input: impl BufRead) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    input.take(FRAME_BYTES).read_until(b'\n', &mut data)?;
    ensure!(data.last() == Some(&b'\n'), "missing or oversized frame");
    Ok(data)
}

#[cfg(test)]
pub(crate) fn dispatch(
    engine: &Engine,
    uid: u32,
    allowed: u32,
    request: Message,
) -> Result<(Value, Option<File>)> {
    dispatch_with_peer(engine, uid, std::process::id(), allowed, request)
}

pub(crate) fn dispatch_with_peer(
    engine: &Engine,
    uid: u32,
    pid: u32,
    allowed: u32,
    request: Message,
) -> Result<(Value, Option<File>)> {
    let user_mode = engine.trust_mode == TrustMode::User;
    match request {
        Message::BootstrapMain { .. } | Message::RecordLanding { .. } => {
            ensure!(
                uid == 0 || (user_mode && uid == allowed),
                "landing publication requires root"
            )
        }
        Message::Lookup { .. }
        | Message::Status { .. }
        | Message::Subscribe { .. }
        | Message::Wait { .. }
        | Message::LandStatus { .. }
        | Message::BreakerList { .. }
        | Message::VerifyRelease { .. }
        | Message::BreakGlassList(_)
        | Message::ReconcileRefs { .. } => {
            ensure!(uid == allowed || uid == 0, "unauthorized socket peer")
        }
        Message::BreakGlassDesktop(_)
        | Message::BreakGlassChallenge(_)
        | Message::BreakGlassVerify { .. } => {
            ensure!(uid == allowed || uid == 0, "unauthorized break-glass peer")
        }
        _ => ensure!(uid == allowed, "unauthorized socket operation"),
    }
    let value = match request {
        Message::Subscribe { .. } => bail!("subscribe must be handled by streaming serve"),
        Message::Wait {
            since_seq,
            timeout_ms,
            include_ephemeral,
        } => {
            let ro = engine.store.open_readonly()?;
            let mut events = ro.events_since(since_seq, include_ephemeral, 256)?;
            if events.is_empty() && timeout_ms > 0 {
                engine
                    .events
                    .wait_for_seq(since_seq, Some(Duration::from_millis(timeout_ms)));
                events = ro.events_since(since_seq, include_ephemeral, 256)?;
            }
            let last_seq = events.last().map_or(since_seq, |e| e.seq);
            let timed_out = events.is_empty();
            json!({
                "kind": "wait",
                "schema_version": store::CONTRACT_SCHEMA_VERSION,
                "contract_sha256": store::contract_sha256_v1(),
                "since_seq": since_seq,
                "last_seq": last_seq,
                "timed_out": timed_out,
                "events": events,
            })
        }
        Message::LandSubmit(args) => engine.land_submit(&args)?,
        Message::LandCancel(args) => engine.land_cancel(&args)?,
        Message::LandStatus { repo } => engine.land_status(repo.as_deref())?,
        Message::LandPause { repo, reason } => engine.land_pause(&repo, reason.as_deref())?,
        Message::LandResume { repo } => engine.land_resume(&repo)?,
        Message::BreakerTrip(args) => engine.breaker_trip(&args)?,
        Message::BreakerList { repo, active_only } => {
            engine.breaker_list(repo.as_deref(), active_only)?
        }
        Message::ReconcileRefs { repo } => engine.reconcile_refs(repo.as_deref())?,
        Message::VerifyRelease { repo, sha } => {
            let auth = engine.verify_plane2_release(&repo, &sha)?;
            json!({
                "ok": true,
                "repo": repo,
                "sha": sha,
                "proof": auth,
            })
        }
        Message::BreakGlassDesktop(args) => {
            let authorizer =
                match std::env::var_os("LOCAL_CI_POLKIT_BUS_SOCKET").filter(|v| !v.is_empty()) {
                    Some(path) => break_glass::PolkitDbusAuthorizer::with_socket(
                        PathBuf::from(path),
                        Duration::from_secs(60),
                    ),
                    None => break_glass::PolkitDbusAuthorizer::system(),
                };
            engine.break_glass_desktop(&args, pid, uid, &authorizer)?
        }
        Message::BreakGlassChallenge(args) => engine.break_glass_challenge(&args)?,
        Message::BreakGlassVerify {
            challenge_id,
            assertion,
        } => engine.break_glass_verify(&challenge_id, &assertion)?,
        Message::BreakGlassList(args) => {
            engine.break_glass_list(args.repo.as_deref(), args.sha.as_deref(), args.active_only)?
        }
        Message::Prepare(query) => engine.prepare(query)?,
        Message::PrepareStatus(query) => engine.prepare_status(query, false)?,
        Message::PrepareCancel(query) => engine.prepare_status(query, true)?,
        Message::JobView { repo, job_id } => engine.job_view(&repo, job_id)?,
        Message::BootstrapMain {
            repo,
            before,
            after,
        } => serde_json::to_value(engine.record_landing(
            repo,
            before,
            after,
            Publication::Bootstrap,
        )?)?,
        Message::RecordLanding {
            repo,
            before,
            after,
        } => serde_json::to_value(engine.record_landing(
            repo,
            before,
            after,
            Publication::Advance,
        )?)?,
        Message::AdmitMain { query } => {
            engine.admit_main(&query)?;
            Value::Null
        }
        Message::Status { repo } => engine.status(&repo)?,
        Message::Doctor { repo, sha } => engine.doctor_at(&repo, sha.as_deref())?,
        Message::Lookup { query } => serde_json::to_value(engine.lookup(&query)?)?,
        Message::Submit { query, retry } => serde_json::to_value(engine.submit(query, retry)?)?,
        Message::Mirror { repo } => json!({"sha":engine.sync(&repo)?}),
        Message::Verify { repo } => {
            engine.registry.repo(&repo)?;
            json!({"sha":vcs::verify(&vcs::mirror_path(&engine.data,&repo))?})
        }
        Message::Bundle { repo } => {
            engine.registry.repo(&repo)?;
            let mirror = vcs::mirror_path(&engine.data, &repo);
            let tmp = tempfile::tempdir_in(&engine.data)?;
            let path = tmp.path().join("archive.bundle");
            vcs::bundle(&mirror, &path)?;
            let file = File::open(&path)?;
            return Ok((
                json!({"size":file.metadata()?.len(),"sha256":hash_file(&path)?}),
                Some(file),
            ));
        }
        Message::Gc {
            repo,
            dry_run,
            max_bytes,
            keep_newest,
        } => {
            let cfg = engine.registry.repo(&repo)?;
            let limit = max_bytes.unwrap_or_else(|| gc::budget(cfg));
            serde_json::to_value(gc::prune_with_keep(
                &gc::root(&engine.data, &repo),
                limit,
                keep_newest.unwrap_or(0),
                dry_run,
            )?)?
        }
        Message::GcAll {
            dry_run,
            max_total_bytes,
            keep_newest_per_repo,
        } => serde_json::to_value(gc::prune_all(
            &engine.data,
            &engine.registry,
            max_total_bytes,
            keep_newest_per_repo.unwrap_or(0),
            dry_run,
        )?)?,
    };
    Ok((value, None))
}

fn peer_closed(stream: &UnixStream) -> bool {
    let mut byte = [0u8; 1];
    let n = unsafe {
        libc::recv(
            stream.as_raw_fd(),
            byte.as_mut_ptr().cast(),
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        )
    };
    if n == 0 {
        return true;
    }
    if n < 0 {
        let err = io::Error::last_os_error();
        return !matches!(
            err.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
        );
    }
    false
}

fn serve_subscribe(
    mut stream: UnixStream,
    engine: &Engine,
    since_seq: u64,
    include_ephemeral: bool,
) -> Result<()> {
    stream.set_read_timeout(None)?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    let ro = engine.store.open_readonly()?;
    let current_seq = ro.max_event_seq()?;
    let handshake = json!({
        "kind": "handshake",
        "schema_version": store::CONTRACT_SCHEMA_VERSION,
        "contract_sha256": store::contract_sha256_v1(),
        "since_seq": since_seq,
        "current_seq": current_seq,
    });
    if writeln!(stream, "{handshake}").is_err() || stream.flush().is_err() {
        return Ok(());
    }
    let mut cursor = since_seq;
    loop {
        // Read events from StoreReadOnly without holding any Engine or EventBus mutex.
        let batch = ro.events_since(cursor, include_ephemeral, 256)?;
        if !batch.is_empty() {
            for ev in batch {
                let frame = json!({
                    "kind": "event",
                    "seq": ev.seq,
                    "repo": ev.repo,
                    "event_kind": ev.event_kind,
                    "occurred_ms": ev.occurred_ms,
                    "ephemeral": ev.ephemeral,
                    "payload": ev.payload,
                });
                if writeln!(stream, "{frame}").is_err() || stream.flush().is_err() {
                    return Ok(());
                }
                cursor = ev.seq;
            }
            continue;
        }
        if engine.events.is_closed() || peer_closed(&stream) {
            return Ok(());
        }
        let observed = engine
            .events
            .wait_for_seq(cursor, Some(Duration::from_millis(500)));
        if observed <= cursor && (engine.events.is_closed() || peer_closed(&stream)) {
            return Ok(());
        }
    }
}

pub fn serve(mut stream: UnixStream, allowed: u32, engine: &Engine) -> Result<()> {
    let peer = rustix::net::sockopt::socket_peercred(&stream)?;
    let uid = peer.uid.as_raw();
    let pid = peer.pid.as_raw_nonzero().get() as u32;
    ensure!(uid == allowed || uid == 0, "unauthorized socket peer");
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    let request = line(BufReader::new(&stream))?;
    let message = serde_json::from_slice::<Message>(&request);
    if let Ok(Message::Subscribe {
        since_seq,
        include_ephemeral,
    }) = message
    {
        return serve_subscribe(stream, engine, since_seq, include_ephemeral);
    }
    let reply = message
        .map_err(anyhow::Error::from)
        .and_then(|msg| dispatch_with_peer(engine, uid, pid, allowed, msg));
    match reply {
        Ok((value, payload)) => {
            writeln!(stream, "{value}")?;
            if let Some(mut file) = payload {
                io::copy(&mut file, &mut stream)?;
            }
        }
        Err(error) => writeln!(stream, "{}", json!({"error":format!("{error:#}")}))?,
    }
    Ok(())
}

pub fn daemon(socket_override: Option<&Path>) -> Result<()> {
    let mut layout = RuntimeLayout::resolve()?;
    if let Some(path) = socket_override {
        ensure!(path.is_absolute(), "--socket must be an absolute path");
        layout.socket = path.to_path_buf();
    }
    let has_listen_fds = std::env::var_os("LISTEN_FDS").is_some();
    let explicit_socket = socket_override.is_some()
        || std::env::var_os("LOCAL_CI_SOCKET").is_some_and(|v| !v.is_empty());

    let (listener, engine) = if has_listen_fds || layout.mode == TrustMode::Root || !explicit_socket
    {
        ensure!(
            std::env::var("LISTEN_PID")? == std::process::id().to_string()
                && std::env::var("LISTEN_FDS")? == "1",
            "expected a single systemd socket"
        );
        let listener = unsafe { UnixListener::from_raw_fd(3) };
        rustix::io::fcntl_setfd(&listener, rustix::io::FdFlags::CLOEXEC)?;
        ensure!(
            listener.local_addr()?.as_pathname() == Some(layout.socket.as_path()),
            "wrong activation socket"
        );
        let engine = Arc::new(Engine::production_with_layout(layout)?);
        (listener, engine)
    } else {
        // User-mode direct bind when --socket or LOCAL_CI_SOCKET is explicitly set
        // outside systemd socket activation. Load and validate engine first.
        let socket_path = layout.socket.clone();
        let engine = Arc::new(Engine::production_with_layout(layout)?);
        if let Some(parent) = socket_path.parent() {
            fs::create_dir_all(parent)?;
        }
        if let Ok(meta) = socket_path.symlink_metadata() {
            ensure!(
                meta.file_type().is_socket(),
                "refusing to replace non-socket {}",
                socket_path.display()
            );
            fs::remove_file(&socket_path)?;
        }
        let listener = UnixListener::bind(&socket_path)?;
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))?;
        (listener, engine)
    };
    let owner = engine.owner.unwrap();
    for repo in engine.registry.repos.keys() {
        let repo = repo.clone();
        let scheduler = engine.clone();
        std::thread::spawn(move || {
            if let Err(e) = scheduler.schedule(&repo) {
                eprintln!("CI scheduler stopped. {e:#}");
                std::process::exit(1);
            }
        });
    }
    let reconciler = engine.clone();
    let reconcile_interval = std::env::var("LOCAL_CI_RECONCILE_INTERVAL_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .map(|ms| Duration::from_millis(ms.max(50)))
        .unwrap_or_else(|| Duration::from_secs(5));
    std::thread::spawn(move || {
        let mut baselines = reconciler.snapshot_main_tips();
        while !reconciler.events.is_closed() {
            std::thread::sleep(reconcile_interval);
            if reconciler.events.is_closed() {
                break;
            }
            for repo in reconciler.changed_main_tips(&mut baselines) {
                if let Err(e) = reconciler.reconcile_refs(Some(&repo)) {
                    eprintln!("CI ref reconciler warning for {repo}. {e:#}");
                }
            }
        }
    });
    for stream in listener.incoming() {
        let stream = stream?;
        let engine = engine.clone();
        std::thread::spawn(move || {
            if let Err(e) = serve(stream, owner, &engine) {
                eprintln!("CI client error. {e:#}");
            }
        });
    }
    Ok(())
}

pub struct Client {
    socket: PathBuf,
    uid: u32,
}

impl Client {
    pub fn system() -> Self {
        Self::connect_default()
    }

    pub fn connect_default() -> Self {
        let euid = rustix::process::geteuid().as_raw();
        if let Some(socket) = std::env::var_os("LOCAL_CI_SOCKET").filter(|v| !v.is_empty()) {
            let path = PathBuf::from(socket);
            let uid = if path == Path::new(SOCKET) { 0 } else { euid };
            return Self { socket: path, uid };
        }
        let root_socket = Path::new(SOCKET);
        if root_socket.exists() {
            return Self {
                socket: root_socket.to_path_buf(),
                uid: 0,
            };
        }
        let user_socket = std::env::var_os("XDG_RUNTIME_DIR")
            .filter(|v| !v.is_empty())
            .map(|dir| PathBuf::from(dir).join("local-ci.sock"))
            .unwrap_or_else(|| PathBuf::from(format!("/run/user/{euid}/local-ci.sock")));
        Self {
            socket: user_socket,
            uid: euid,
        }
    }

    #[cfg(test)]
    pub fn fixture(socket: PathBuf) -> Self {
        Self {
            socket,
            uid: rustix::process::geteuid().as_raw(),
        }
    }

    fn send(&self, msg: &Message) -> Result<(Value, BufReader<UnixStream>)> {
        let mut stream =
            UnixStream::connect(&self.socket).context("local CI daemon unavailable")?;
        authenticate(&stream, self.uid)?;
        stream.set_read_timeout(Some(Duration::from_secs(120)))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        serde_json::to_writer(&stream, msg)?;
        stream.write_all(b"\n")?;
        let mut reader = BufReader::new(stream);
        let value: Value = serde_json::from_slice(&line(&mut reader)?)?;
        if let Some(error) = value.get("error").and_then(Value::as_str) {
            bail!("{error}");
        }
        Ok((value, reader))
    }

    pub fn call(&self, msg: Message) -> Result<Value> {
        Ok(self.send(&msg)?.0)
    }

    pub fn is_reachable(&self) -> bool {
        self.socket.exists()
    }

    pub fn wait_events(
        &self,
        since_seq: u64,
        timeout_ms: u64,
        include_ephemeral: bool,
    ) -> Result<Value> {
        let mut stream =
            UnixStream::connect(&self.socket).context("local CI daemon unavailable")?;
        authenticate(&stream, self.uid)?;
        stream.set_read_timeout(Some(
            Duration::from_millis(timeout_ms).saturating_add(Duration::from_secs(30)),
        ))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        let msg = Message::Wait {
            since_seq,
            timeout_ms,
            include_ephemeral,
        };
        serde_json::to_writer(&stream, &msg)?;
        stream.write_all(b"\n")?;
        let mut reader = BufReader::new(stream);
        let value: Value = serde_json::from_slice(&line(&mut reader)?)?;
        if let Some(error) = value.get("error").and_then(Value::as_str) {
            bail!("{error}");
        }
        Ok(value)
    }

    pub fn subscribe(
        &self,
        since_seq: u64,
        include_ephemeral: bool,
    ) -> Result<(Value, BufReader<UnixStream>)> {
        let mut stream =
            UnixStream::connect(&self.socket).context("local CI daemon unavailable")?;
        authenticate(&stream, self.uid)?;
        stream.set_read_timeout(Some(Duration::from_secs(60)))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        let msg = Message::Subscribe {
            since_seq,
            include_ephemeral,
        };
        serde_json::to_writer(&stream, &msg)?;
        stream.write_all(b"\n")?;
        stream.flush()?;
        let mut reader = BufReader::new(stream);
        let handshake: Value = serde_json::from_slice(&line(&mut reader)?)?;
        if let Some(error) = handshake.get("error").and_then(Value::as_str) {
            bail!("{error}");
        }
        Ok((handshake, reader))
    }

    pub fn lookup(&self, query: &Selector) -> Result<Option<Proof>> {
        let proof: Option<Proof> = serde_json::from_value(self.call(Message::Lookup {
            query: query.clone(),
        })?)?;
        if let Some(proof) = &proof {
            let job = &proof.job;
            let r = &job.identity.revision;
            ensure!(
                r.repo == query.repo
                    && r.scope == query.scope
                    && r.git_ref == query.git_ref
                    && query.sha.as_ref().is_none_or(|s| s == &r.sha)
                    && query.prior_sha.as_ref().is_none_or(|s| s == &r.prior_sha),
                "daemon returned another revision"
            );
            if job.state == crate::engine::State::Passed {
                let receipt = proof.receipt.as_ref().context("missing receipt")?;
                ensure!(
                    receipt.payload.verdict == crate::receipt::Verdict::Passed,
                    "wrong verdict"
                );
            }
        }
        Ok(proof)
    }

    pub fn admit_main(&self, query: &Selector) -> Result<()> {
        if query.scope == crate::receipt::Scope::Landed {
            self.call(Message::AdmitMain {
                query: query.clone(),
            })?;
        }
        Ok(())
    }

    pub fn run(&self, query: Selector, retry: bool) -> Result<Job> {
        if !retry {
            self.admit_main(&query)?;
        }
        self.submit(query, retry)
    }

    pub fn submit(&self, query: Selector, retry: bool) -> Result<Job> {
        Ok(serde_json::from_value(
            self.call(Message::Submit { query, retry })?,
        )?)
    }

    pub fn bundle(&self, repo: &str, path: &Path) -> Result<()> {
        let (header, mut stream) = self.send(&Message::Bundle { repo: repo.into() })?;
        let size = header["size"].as_u64().context("bundle size")?;
        let mut out = File::create_new(path)?;
        ensure!(
            io::copy(&mut stream, &mut out)? == size && header["sha256"] == hash_file(path)?,
            "bundle transfer incomplete"
        );
        out.sync_all()?;
        Ok(())
    }
}
