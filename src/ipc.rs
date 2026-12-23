use crate::config::{hash_file, SOCKET};
use crate::engine::{Attempt, Engine, Job, Prepare, Proof, Publication, Selector};
use crate::{gc, vcs};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Write};
use std::os::fd::FromRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

pub(crate) const FRAME_BYTES: u64 = 1024 * 1024;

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
    },
    Doctor {
        repo: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sha: Option<String>,
    },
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

pub(crate) fn dispatch(
    engine: &Engine,
    uid: u32,
    allowed: u32,
    request: Message,
) -> Result<(Value, Option<File>)> {
    match request {
        Message::BootstrapMain { .. } | Message::RecordLanding { .. } => {
            ensure!(uid == 0, "landing publication requires root")
        }
        Message::Lookup { .. } | Message::Status { .. } => {
            ensure!(uid == allowed || uid == 0, "unauthorized socket peer")
        }
        _ => ensure!(uid == allowed, "unauthorized socket operation"),
    }
    let value = match request {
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
        Message::Gc { repo, dry_run } => {
            let cfg = engine.registry.repo(&repo)?;
            serde_json::to_value(gc::prune(
                &gc::root(&engine.data, &repo),
                gc::budget(cfg),
                dry_run,
            )?)?
        }
    };
    Ok((value, None))
}

pub fn serve(mut stream: UnixStream, allowed: u32, engine: &Engine) -> Result<()> {
    let uid = rustix::net::sockopt::socket_peercred(&stream)?.uid.as_raw();
    ensure!(uid == allowed || uid == 0, "unauthorized socket peer");
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    let request = line(BufReader::new(&stream))?;
    let message = serde_json::from_slice::<Message>(&request);
    let reply = message
        .map_err(anyhow::Error::from)
        .and_then(|msg| dispatch(engine, uid, allowed, msg));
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

pub fn daemon() -> Result<()> {
    ensure!(rustix::process::geteuid().is_root(), "daemon requires root");
    ensure!(
        std::env::var("LISTEN_PID")? == std::process::id().to_string()
            && std::env::var("LISTEN_FDS")? == "1",
        "expected a single systemd socket"
    );
    let listener = unsafe { UnixListener::from_raw_fd(3) };
    rustix::io::fcntl_setfd(&listener, rustix::io::FdFlags::CLOEXEC)?;
    ensure!(
        listener.local_addr()?.as_pathname() == Some(Path::new(SOCKET)),
        "wrong activation socket"
    );
    let engine = Arc::new(Engine::production()?);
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
    socket: std::path::PathBuf,
    uid: u32,
}

impl Client {
    pub fn system() -> Self {
        Self {
            socket: SOCKET.into(),
            uid: 0,
        }
    }
    #[cfg(test)]
    pub fn fixture(socket: std::path::PathBuf) -> Self {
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
