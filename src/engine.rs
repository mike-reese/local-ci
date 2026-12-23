mod preparation;
use crate::config::{
    atomic, digest, hash_file, publish_evidence, read_json, root_owned, uid, Registry, Repo, BIN,
    DATA, ETC, MAIN,
};
use crate::receipt::{load_key, lower_hex, Identity, Receipt, Revision, Scope, Verdict};
use crate::{gc, runner, vcs, verdict};
use anyhow::{ensure, Context, Result};
pub use preparation::{Attempt, Prepare};
use preparation::{Disposition, Preparation};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Queued,
    Running,
    Passed,
    Failed,
    Superseded,
}

impl State {
    pub fn active(self) -> bool {
        matches!(self, Self::Queued | Self::Running)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Job {
    pub job_id: u64,
    pub identity: Identity,
    pub state: State,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    preparation: Option<Preparation>,
}

impl Job {
    fn receipt_path(&self, data: &Path) -> PathBuf {
        data.join("receipts")
            .join(&self.identity.revision.repo)
            .join(format!(
                "{}.{}",
                self.job_id,
                if self.candidate().is_some() {
                    "prepared"
                } else {
                    "json"
                }
            ))
    }

    fn authenticate(&self, data: &Path, registry: &Registry, public: &[u8]) -> Result<Receipt> {
        let repo = registry.repo(&self.identity.revision.repo)?;
        let path = self.receipt_path(data);
        let meta = path.symlink_metadata()?;
        ensure!(
            meta.is_file()
                && meta.nlink() == 1
                && meta.uid() == rustix::process::geteuid().as_raw()
                && meta.mode() & 0o777 == 0o600,
            "untrusted receipt"
        );
        let raw = fs::read(&path)?;
        let signed: Receipt = serde_json::from_slice(&raw)?;
        ensure!(
            serde_json::from_slice::<Value>(&raw)? == serde_json::to_value(&signed)?,
            "invalid receipt shape"
        );
        let require_artifacts = repo.requires_sealed_artifacts(self.identity.revision.scope);
        match self.binding(data, signed.payload.verdict)? {
            Some(binding) => signed.verify_preparation(
                public,
                &self.identity,
                require_artifacts,
                Some(&binding),
            )?,
            None => signed.verify(public, &self.identity, require_artifacts)?,
        }
        ensure!(
            signed.payload.job_id.is_none_or(|id| id == self.job_id),
            "receipt job mismatch"
        );
        Ok(signed)
    }
}

#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Selector {
    pub repo: String,
    pub scope: Scope,
    pub git_ref: String,
    pub sha: Option<String>,
    pub prior_sha: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Landing {
    repo: String,
    before: String,
    after: String,
    job_id: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Publication {
    Bootstrap,
    Advance,
    CurrentMain,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ledger {
    landings: Vec<Landing>,
    jobs: Vec<Job>,
}

fn same_landing(a: &Revision, b: &Revision) -> bool {
    a.scope == Scope::Landed
        && b.scope == Scope::Landed
        && a.repo == b.repo
        && a.git_ref == b.git_ref
        && a.sha == b.sha
        && a.prior_sha == b.prior_sha
        && a.tree == b.tree
}

impl Ledger {
    fn read(data: &Path) -> Result<Self> {
        let path = data.join("ledger.json");
        let ledger = if path.try_exists()? {
            read_json::<Self>(&path).context("reading coordinator ledger")?
        } else {
            Self::default()
        };
        ledger.check_history()?;
        Ok(ledger)
    }

    fn check_history(&self) -> Result<()> {
        let mut landings = self.landings.iter();
        let mut tips = std::collections::BTreeMap::new();
        let mut attempts = std::collections::BTreeMap::new();
        let mut keys = std::collections::BTreeSet::new();
        for (index, job) in self.jobs.iter().enumerate() {
            ensure!(job.job_id == index as u64 + 1, "missing job in ledger");
            let id = &job.identity;
            let revision = &id.revision;
            if let Some(prep) = &job.preparation {
                prep.check(job)?;
                if let Some(key) = prep.key() {
                    ensure!(
                        keys.insert((&revision.repo, key)),
                        "duplicate preparation key"
                    );
                }
                if job.candidate().is_some() {
                    continue;
                }
            }
            if revision.scope != Scope::Landed {
                continue;
            }
            let previous = attempts.insert(id.run_id, id.attempt);
            if id.attempt > 1 {
                let original = id
                    .run_id
                    .checked_sub(1)
                    .and_then(|i| self.jobs.get(i as usize));
                ensure!(
                    original.is_some_and(|first| first.candidate().is_none()
                        && first.identity.attempt == 1
                        && first.job_id < job.job_id
                        && same_landing(&first.identity.revision, revision))
                        && previous == Some(id.attempt - 1),
                    "retry has no matching landing"
                );
                continue;
            }
            let entry = landings.next().context("missing landing history")?;
            ensure!(
                entry.job_id == job.job_id
                    && id.run_id == job.job_id
                    && id.attempt == 1
                    && revision.git_ref == MAIN
                    && entry.repo == revision.repo
                    && entry.before == revision.prior_sha
                    && entry.after == revision.sha
                    && tips
                        .insert(&entry.repo, &entry.after)
                        .is_none_or(|tip| tip == &entry.before),
                "inconsistent landing history"
            );
        }
        ensure!(landings.next().is_none(), "landing without a queued job");
        Ok(())
    }

    fn find(&self, query: &Selector) -> Option<&Job> {
        self.jobs.iter().rev().find(|job| {
            let r = &job.identity.revision;
            job.candidate().is_none()
                && query.repo == r.repo
                && query.git_ref == r.git_ref
                && query.scope == r.scope
                && query.sha.as_ref().is_none_or(|sha| sha == &r.sha)
                && query
                    .prior_sha
                    .as_ref()
                    .is_none_or(|prior| prior == &r.prior_sha)
        })
    }

    fn submit(&mut self, data: &Path, revision: Revision, retry: bool) -> Result<Job> {
        let next_id = self.jobs.len() as u64 + 1;
        let previous = self.jobs.iter_mut().rev().find(|job| {
            let r = &job.identity.revision;
            job.candidate().is_none()
                && r.repo == revision.repo
                && r.scope == revision.scope
                && r.git_ref == revision.git_ref
                && (r.scope == Scope::Review || r.sha == revision.sha)
        });
        let (run_id, attempt) = match previous.as_deref() {
            Some(prev)
                if prev.identity.revision == revision
                    && (revision.scope == Scope::Landed || prev.state != State::Superseded) =>
            {
                if !retry || prev.state.active() {
                    return Ok(prev.clone());
                }
                (
                    prev.identity.run_id,
                    prev.identity
                        .attempt
                        .checked_add(1)
                        .context("attempt overflow")?,
                )
            }
            Some(prev) if same_landing(&prev.identity.revision, &revision) => (
                prev.identity.run_id,
                prev.identity
                    .attempt
                    .checked_add(1)
                    .context("attempt overflow")?,
            ),
            _ => {
                ensure!(!retry, "retry requires the same current run");
                (next_id, 1)
            }
        };
        if let Some(prev) = previous.filter(|job| job.state.active()) {
            prev.state = State::Superseded;
            prev.reason = "replaced by newer CI job".into();
        }
        self.enqueue(data, revision, Some((run_id, attempt)), None)
    }

    fn enqueue(
        &mut self,
        data: &Path,
        revision: Revision,
        run: Option<(u64, u32)>,
        preparation: Option<Preparation>,
    ) -> Result<Job> {
        let next_id = self.jobs.len() as u64 + 1;
        let (run_id, attempt) = run.unwrap_or((next_id, 1));
        let target = gc::root(data, &revision.repo);
        fs::create_dir_all(&target)?;
        ensure!(target.symlink_metadata()?.is_dir(), "invalid target root");
        let job = Job {
            job_id: next_id,
            preparation,
            identity: Identity {
                run_id,
                attempt,
                revision,
            },
            state: State::Queued,
            reason: String::new(),
        };
        self.jobs.push(job.clone());
        Ok(job)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    pub job: Job,
    pub receipt: Option<Receipt>,
}

pub struct Engine {
    pub data: PathBuf,
    pub registry: Registry,
    key: Ed25519KeyPair,
    pub owner: Option<u32>,
    pub builder: u32,
    binary: String,
    admission: std::collections::BTreeMap<String, Mutex<()>>,
    ledger: Mutex<Ledger>,
    ready: Condvar,
}

struct Installation {
    registry: Registry,
    key: Ed25519KeyPair,
    owner: u32,
    builder: u32,
    binary: String,
}

fn check_installed_binary() -> Result<()> {
    root_owned(Path::new(BIN), false)?;
    let binary = fs::metadata(BIN)?;
    let active = fs::metadata("/proc/self/exe")?;
    ensure!(
        binary.dev() == active.dev() && binary.ino() == active.ino(),
        "installed worker changed, restart coordinator"
    );
    Ok(())
}

impl Installation {
    fn read() -> Result<Self> {
        ensure!(
            rustix::process::geteuid().is_root(),
            "coordinator requires root"
        );
        let data = Path::new(DATA);
        let etc = Path::new(ETC);
        for dir in [
            etc,
            data,
            &data.join("jobs"),
            &data.join("mirrors"),
            &data.join("receipts"),
            &data.join("cache"),
            &data.join("cache/targets"),
        ] {
            root_owned(dir, true)?;
        }
        let config = etc.join("repos.toml");
        root_owned(&config, false)?;
        for dir in Path::new(BIN).ancestors().skip(1) {
            root_owned(dir, true)?;
        }
        check_installed_binary()?;
        let registry = Registry::read(&config)?;
        let owner_user = registry.resolved_owner_user()?;
        let builder_user = registry.resolved_builder_user();
        let owner = uid(&owner_user)?;
        let builder = uid(&builder_user)?;
        ensure!(owner != builder, "builder must not be owner");
        registry.check_sources(&registry.resolved_source_root()?)?;
        for repo in registry.repos.values() {
            if let Some(fetch) = &repo.network_fetch {
                fetch.check_helper()?;
            }
            if let Some(policy) = &repo.verification {
                policy.compiler_hash(true)?;
            }
            vcs::source_tip(repo, MAIN, Some(owner))?;
        }
        Ok(Self {
            registry,
            key: load_key(etc)?,
            owner,
            builder,
            binary: hash_file(Path::new("/proc/self/exe"))?,
        })
    }

    fn inspect(&self, data: &Path, receipts: bool) -> Result<Value> {
        let ledger = Ledger::read(data)?;
        runner::check_storage(data, self.registry.repos.values().any(|repo| repo.pnpm))?;
        let mut summary = json!({
            "ok": true,
            "repositories": self.registry.repos.len(),
            "jobs": ledger.jobs.len(),
            "runner_binary_sha256": self.binary
        });
        if receipts {
            let mut audit = ReceiptAudit::default();
            for job in ledger.jobs {
                self.registry.repo(&job.identity.revision.repo)?;
                match job.state {
                    State::Queued | State::Running => audit.skipped_active += 1,
                    State::Superseded => audit.skipped_superseded += 1,
                    State::Failed
                        if matches!(job.receipt_path(data).symlink_metadata(),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound) =>
                    {
                        audit.unsigned_failures += 1;
                    }
                    State::Passed | State::Failed => {
                        let receipt = job
                            .authenticate(data, &self.registry, self.key.public_key().as_ref())
                            .with_context(|| format!("checking receipt for job {}", job.job_id))?;
                        ensure!(
                            (receipt.payload.verdict == Verdict::Passed)
                                == (job.state == State::Passed),
                            "receipt disagrees with job {}",
                            job.job_id
                        );
                        if job.state == State::Passed {
                            audit.verified_passes += 1;
                        } else {
                            audit.verified_failures += 1;
                        }
                        audit.verified_receipts += 1;
                    }
                }
            }
            summary
                .as_object_mut()
                .unwrap()
                .extend(serde_json::to_value(audit)?.as_object().unwrap().clone());
        }
        Ok(summary)
    }
}

#[derive(Default, Serialize)]
struct ReceiptAudit {
    verified_receipts: usize,
    verified_passes: usize,
    verified_failures: usize,
    unsigned_failures: usize,
    skipped_active: usize,
    skipped_superseded: usize,
}

impl Engine {
    pub fn preflight(receipts: bool) -> Result<Value> {
        Installation::read()?.inspect(Path::new(DATA), receipts)
    }

    pub fn production() -> Result<Self> {
        let install = Installation::read()?;
        Self::open(
            Path::new(DATA),
            install.registry,
            install.key,
            Some(install.owner),
            install.builder,
            install.binary,
        )
    }

    pub fn open(
        data: &Path,
        registry: Registry,
        key: Ed25519KeyPair,
        owner: Option<u32>,
        builder: u32,
        binary: String,
    ) -> Result<Self> {
        let ledger = Ledger::read(data)?;
        let admission = registry
            .repos
            .keys()
            .map(|name| (name.clone(), Mutex::new(())))
            .collect();
        let engine = Self {
            data: data.to_owned(),
            registry,
            key,
            owner,
            builder,
            binary,
            ledger: Mutex::new(ledger),
            admission,
            ready: Condvar::new(),
        };
        engine.reconcile()?;
        if engine.owner.is_some() {
            for repo in engine.registry.repos.keys() {
                gc::recover(&gc::root(&engine.data, repo))?;
            }
        }
        engine.refresh_policies()?;
        Ok(engine)
    }

    fn policy(&self, repo: &Repo) -> Result<String> {
        let compiler = repo
            .verification
            .as_ref()
            .map(|v| v.compiler_hash(self.owner.is_some()))
            .transpose()?;
        Ok(digest(&serde_json::to_vec(&(
            verdict::ABI,
            repo,
            compiler,
        ))?))
    }

    fn policy_at(&self, name: &str, sha: &str) -> Result<String> {
        let repo = self.registry.repo(name)?;
        let mirror = vcs::mirror_path(&self.data, name);
        let files = vcs::verification_files(&mirror, sha, None)?;
        Ok(digest(&serde_json::to_vec(&(self.policy(repo)?, files))?))
    }

    fn refresh_policies(&self) -> Result<()> {
        for (name, repo) in &self.registry.repos {
            let tip = self
                .ledger
                .lock()
                .unwrap()
                .landings
                .iter()
                .rev()
                .find(|l| &l.repo == name)
                .cloned();
            let Some(tip) = tip else { continue };
            if vcs::source_tip(repo, MAIN, self.owner)? != tip.after {
                continue;
            }
            let policy = self.policy_at(name, &tip.after)?;
            let query = Selector {
                repo: name.clone(),
                scope: Scope::Landed,
                git_ref: MAIN.into(),
                sha: Some(tip.after),
                prior_sha: Some(tip.before),
            };
            let changed = self
                .ledger
                .lock()
                .unwrap()
                .find(&query)
                .is_some_and(|job| job.identity.revision.policy_sha256 != policy);
            if changed {
                self.submit(query, false)?;
            }
        }
        Ok(())
    }

    fn mutate<T>(&self, change: impl FnOnce(&mut Ledger) -> Result<T>) -> Result<T> {
        let mut guard = self.ledger.lock().unwrap();
        let mut state = guard.clone();
        let result = change(&mut state)?;
        atomic(
            &self.data.join("ledger.json"),
            &serde_json::to_vec(&state)?,
            0o600,
        )?;
        *guard = state;
        Ok(result)
    }

    fn reconcile(&self) -> Result<()> {
        let interrupted: Vec<_> = self
            .ledger
            .lock()
            .unwrap()
            .jobs
            .iter()
            .filter(|j| matches!(j.state, State::Running | State::Superseded))
            .cloned()
            .collect();
        for job in interrupted {
            if job.state == State::Superseded && !runner::has_scratch(&self.data, job.job_id)? {
                continue;
            }
            if self.owner.is_some() {
                self.quiesce_interrupted(&job, runner::stop, runner::require_idle)?;
            }
            runner::cleanup(&self.data, job.job_id)?;
            if job.state == State::Superseded {
                continue;
            }
            let evidence = self.read_receipt(&job);
            let reason = self.path(&job).with_extension("reason");
            self.mutate(|ledger| {
                let record = &mut ledger.jobs[(job.job_id - 1) as usize];
                if record.stopping() {
                    record.stopped();
                    return Ok(());
                }
                if let Ok(proof) = &evidence {
                    if proof.payload.verdict == Verdict::Failed {
                        record.failure(proof.payload.gate.as_ref());
                    }
                }
                record.state = match evidence {
                    Ok(proof) if proof.payload.verdict == Verdict::Passed => State::Passed,
                    _ => {
                        record.reason = if reason.try_exists()? {
                            fs::read_to_string(reason)?
                        } else {
                            "coordinator interrupted, retry required".into()
                        };
                        State::Failed
                    }
                };
                Ok(())
            })?;
        }
        Ok(())
    }

    fn path(&self, job: &Job) -> PathBuf {
        job.receipt_path(&self.data)
    }

    fn read_receipt(&self, job: &Job) -> Result<Receipt> {
        let signed =
            job.authenticate(&self.data, &self.registry, self.key.public_key().as_ref())?;
        let repo = self.registry.repo(&job.identity.revision.repo)?;
        let require_artifacts = repo.requires_sealed_artifacts(job.identity.revision.scope);
        if signed.payload.verdict == Verdict::Passed {
            if let Some(plan) = verdict::Plan::for_job(repo, &job.identity)? {
                signed
                    .payload
                    .gate
                    .as_ref()
                    .context("missing signed verdict")?
                    .validate(job.job_id, &job.identity, &plan)?;
            }
        }
        if signed.payload.verdict == Verdict::Passed && require_artifacts {
            let artifacts = repo.artifacts.as_ref().unwrap();
            let dir = self
                .data
                .join("jobs")
                .join(job.job_id.to_string())
                .join("sealed");
            for name in [&artifacts.binary, &artifacts.web_archive] {
                let meta = dir
                    .join(name)
                    .symlink_metadata()
                    .with_context(|| format!("missing sealed {name}"))?;
                ensure!(
                    meta.is_file()
                        && meta.nlink() == 1
                        && meta.len() != 0
                        && meta.mode() & 0o222 == 0
                        && meta.uid() == rustix::process::geteuid().as_raw(),
                    "unsealed artifact"
                );
            }
        }
        if signed.payload.verdict == Verdict::Passed {
            if let Some(publish) = &repo.publish {
                let sealed = self
                    .data
                    .join("jobs")
                    .join(job.job_id.to_string())
                    .join("sealed");
                for name in &publish.required_files {
                    let meta = sealed.join(name).symlink_metadata()?;
                    ensure!(
                        meta.is_file()
                            && meta.mode() & 0o222 == 0
                            && meta.uid() == rustix::process::geteuid().as_raw(),
                        "unsealed publish file"
                    );
                }
                for dir_name in &publish.dirs {
                    ensure!(
                        sealed.join(dir_name).symlink_metadata()?.is_dir(),
                        "missing sealed directory {dir_name}"
                    );
                }
            }
        }
        Ok(signed)
    }

    fn valid(&self, r: &Revision, require_tip: bool) -> Result<bool> {
        let repo = self.registry.repo(&r.repo)?;
        if require_tip && r.scope == Scope::Landed {
            let ledger = self.ledger.lock().unwrap();
            let tip = ledger
                .landings
                .iter()
                .rev()
                .find(|entry| entry.repo == r.repo);
            if !tip.is_some_and(|entry| entry.after == r.sha && entry.before == r.prior_sha) {
                return Ok(false);
            }
        }
        if self.owner.is_some() {
            let path = Path::new(ETC).join("repos.toml");
            root_owned(&path, false)?;
            let current = Registry::read(&path)?;
            ensure!(
                serde_json::to_vec(current.repo(&r.repo)?)? == serde_json::to_vec(repo)?,
                "installed policy changed, restart coordinator"
            );
            check_installed_binary()?;
        }
        Ok(self.policy_at(&r.repo, &r.sha)? == r.policy_sha256
            && ((!require_tip && r.scope == Scope::Landed)
                || vcs::source_tip(repo, &r.git_ref, self.owner)? == r.sha))
    }

    pub fn sync(&self, repo: &str) -> Result<String> {
        let source = self.registry.repo(repo)?;
        let _guard = self.admission[repo].lock().unwrap();
        vcs::mirror(&vcs::mirror_path(&self.data, repo), source, self.owner)
    }

    pub fn admit_main(&self, query: &Selector) -> Result<Option<Landing>> {
        ensure!(
            query.scope == Scope::Landed && query.git_ref == MAIN,
            "only main can land"
        );
        let source = self.registry.repo(&query.repo)?;
        let after = query.sha.as_ref().context("missing landed SHA")?;
        let before = {
            let ledger = self.ledger.lock().unwrap();
            ledger
                .landings
                .iter()
                .rfind(|entry| entry.repo == query.repo)
                .map(|entry| entry.after.clone())
        };
        let Some(before) = before else {
            return Ok(None);
        };
        if before == *after || vcs::source_tip(source, MAIN, self.owner)? != *after {
            return Ok(None);
        }
        ensure!(
            query.prior_sha.as_ref().is_none_or(|p| p == &before),
            "wrong prior SHA"
        );
        self.record_landing(
            query.repo.clone(),
            before,
            after.clone(),
            Publication::CurrentMain,
        )
        .map(Some)
    }

    pub fn record_landing(
        &self,
        repo: String,
        before: String,
        after: String,
        publication: Publication,
    ) -> Result<Landing> {
        let source = self.registry.repo(&repo)?;
        let _guard = self.admission[&repo].lock().unwrap();
        ensure!(
            lower_hex(&before, 40) && lower_hex(&after, 40) && before != after,
            "expected two distinct full SHA-1 commits"
        );
        {
            let ledger = self.ledger.lock().unwrap();
            let mut previous = None;
            for entry in ledger.landings.iter().filter(|entry| entry.repo == repo) {
                if entry.after == after {
                    ensure!(
                        entry.before == before
                            && (publication == Publication::Bootstrap) == previous.is_none(),
                        "conflicting landing"
                    );
                    return Ok(entry.clone());
                }
                previous = Some(entry.after.as_str());
            }
            match publication {
                Publication::Bootstrap => ensure!(previous.is_none(), "main already bootstrapped"),
                Publication::Advance | Publication::CurrentMain => ensure!(
                    previous == Some(&before),
                    "missing or discontinuous landing history"
                ),
            }
        }
        let mirror = vcs::mirror_path(&self.data, &repo);
        let main = vcs::mirror(&mirror, source, self.owner)?;
        ensure!(
            publication == Publication::Advance || main == after,
            "landing requires current main"
        );
        for (base, tip) in [(&before, &after), (&after, &main)] {
            ensure!(
                vcs::rev(&mirror, base)? == *base,
                "expected a commit object"
            );
            vcs::git(&mirror, &["merge-base", "--is-ancestor", base, tip])
                .context("landing is outside mirrored main history")?;
        }
        let revision = Revision {
            repo: repo.clone(),
            scope: Scope::Landed,
            git_ref: MAIN.into(),
            tree: vcs::git(&mirror, &["rev-parse", &format!("{after}^{{tree}}")])?,
            sha: after.clone(),
            prior_sha: before.clone(),
            policy_sha256: self.policy_at(&repo, &after)?,
        };
        let prepared = if main == after {
            self.prepared_landing(&revision)?
        } else {
            None
        };
        ensure!(
            vcs::source_tip(source, MAIN, self.owner)? == main,
            "main changed during admission"
        );
        let landing = self.mutate(|ledger| {
            let job = if let Some((id, signed)) = prepared {
                let job = &mut ledger.jobs[(id - 1) as usize];
                ensure!(
                    job.state == State::Passed && job.identity.revision == revision,
                    "preparation changed"
                );
                job.preparation
                    .as_mut()
                    .context("missing preparation")?
                    .disposition = Disposition::Promoted;
                let path = self.path(job);
                if path.try_exists()? {
                    let existing = self.read_receipt(job)?;
                    ensure!(
                        serde_json::to_vec(&existing)? == serde_json::to_vec(&signed)?,
                        "conflicting promotion receipt"
                    );
                } else {
                    publish_evidence(&path, &serde_json::to_vec(&signed)?)?;
                }
                job.clone()
            } else {
                ledger.submit(&self.data, revision, false)?
            };
            for other in &mut ledger.jobs {
                let r = &other.identity.revision;
                if other.candidate().is_some()
                    && r.repo == repo
                    && (r.prior_sha != after || publication == Publication::Bootstrap)
                    && !other.stopping()
                    && (other.state.active() || other.state == State::Passed)
                {
                    other.invalidate("landing changed the preparation base or prior job");
                }
            }
            let entry = Landing {
                repo,
                before,
                after,
                job_id: job.job_id,
            };
            ledger.landings.push(entry.clone());
            Ok(entry)
        })?;
        self.ready.notify_all();
        Ok(landing)
    }

    pub fn submit(&self, query: Selector, retry: bool) -> Result<Job> {
        let repo = self.registry.repo(&query.repo)?;
        let _guard = self.admission[&query.repo].lock().unwrap();
        vcs::check_ref(&query.git_ref)?;
        let revision = match query.scope {
            Scope::Landed => {
                ensure!(query.git_ref == MAIN, "only main can land");
                let sha = query.sha.as_ref().context("missing landed SHA")?;
                let mut revision = {
                    let ledger = self.ledger.lock().unwrap();
                    let landing = ledger
                        .landings
                        .iter()
                        .find(|entry| entry.repo == query.repo && &entry.after == sha)
                        .context("missing authenticated landing")?;
                    ensure!(
                        query
                            .prior_sha
                            .as_ref()
                            .is_none_or(|p| p == &landing.before),
                        "wrong prior SHA"
                    );
                    ledger
                        .find(&query)
                        .context("missing landing job")?
                        .identity
                        .revision
                        .clone()
                };
                let policy = self.policy_at(&revision.repo, &revision.sha)?;
                let rotating = policy != revision.policy_sha256;
                revision.policy_sha256 = policy;
                ensure!(
                    self.valid(&revision, rotating || retry || query.prior_sha.is_none())?,
                    "stale landed request"
                );
                revision
            }
            Scope::Review => {
                let mirror = vcs::mirror_path(&self.data, &query.repo);
                let main = vcs::mirror(&mirror, repo, self.owner)?;
                let sha = vcs::rev(&mirror, &query.git_ref)?;
                ensure!(
                    query.sha.as_ref() == Some(&sha)
                        && sha == vcs::source_tip(repo, &query.git_ref, self.owner)?,
                    "requested SHA does not match current ref"
                );
                let prior_sha = if main != sha {
                    vcs::git(&mirror, &["merge-base", &main, &sha])?
                } else {
                    vcs::rev(&mirror, &format!("{sha}^1"))
                        .context("cannot establish prior commit")?
                };
                ensure!(
                    query
                        .prior_sha
                        .as_ref()
                        .is_none_or(|prior| prior == &prior_sha),
                    "wrong prior SHA, expected {prior_sha}"
                );
                let policy_sha256 = self.policy_at(&query.repo, &sha)?;
                Revision {
                    repo: query.repo,
                    scope: Scope::Review,
                    git_ref: query.git_ref,
                    tree: vcs::git(&mirror, &["rev-parse", &format!("{sha}^{{tree}}")])?,
                    sha,
                    prior_sha,
                    policy_sha256,
                }
            }
        };
        let target = gc::root(&self.data, &revision.repo);
        let job = self.mutate(|ledger| ledger.submit(&self.data, revision, retry))?;
        if job.state == State::Passed {
            self.read_receipt(&job)?;
            ensure!(
                target.symlink_metadata()?.is_dir(),
                "missing target directory"
            );
        }
        self.wake_queue(&job);
        Ok(job)
    }

    pub fn lookup(&self, query: &Selector) -> Result<Option<Proof>> {
        self.registry.repo(&query.repo)?;
        let Some(mut job) = self.ledger.lock().unwrap().find(query).cloned() else {
            return Ok(None);
        };
        if job.state != State::Superseded
            && !self.valid(&job.identity.revision, query.sha.is_none())?
        {
            job.state = State::Superseded;
            job.reason = "policy or Git ref changed".into();
        }
        let receipt = match job.state {
            State::Passed => {
                ensure!(
                    gc::root(&self.data, &query.repo)
                        .symlink_metadata()?
                        .is_dir(),
                    "invalid CI target"
                );
                let proof = self.read_receipt(&job)?;
                ensure!(
                    proof.payload.verdict == Verdict::Passed,
                    "missing passing evidence"
                );
                Some(proof)
            }
            State::Failed => self
                .read_receipt(&job)
                .ok()
                .filter(|p| p.payload.verdict == Verdict::Failed),
            _ => None,
        };
        ensure!(
            self.ledger
                .lock()
                .unwrap()
                .find(query)
                .is_some_and(|current| current.job_id == job.job_id
                    && (current.state == job.state
                        || job.state == State::Superseded
                        || job.state.active())),
            "CI attempt changed during lookup"
        );
        Ok(Some(Proof { job, receipt }))
    }

    pub fn status(&self, repo: &str) -> Result<Value> {
        let query = Selector {
            repo: repo.into(),
            scope: Scope::Landed,
            git_ref: MAIN.into(),
            sha: None,
            prior_sha: None,
        };
        self.registry.repo(repo)?;
        let target_bytes = gc::measure(&gc::root(&self.data, repo))?;
        let proof = self.lookup(&query)?.context("no landed CI run")?;
        let job = proof.job;
        ensure!(job.state != State::Superseded, "latest run is superseded");
        let id = job.identity;
        Ok(json!({
            "version": 1,
            "repo": repo,
            "ok": job.state == State::Passed,
            "state": job.state,
            "sha": id.revision.sha,
            "run_id": id.run_id,
            "attempt": id.attempt,
            "target_bytes": target_bytes
        }))
    }

    fn claim(&self, repo: &str) -> Result<Option<Job>> {
        self.mutate(|state| {
            if state
                .jobs
                .iter()
                .any(|j| j.identity.revision.repo == repo && j.state == State::Running)
            {
                return Ok(None);
            }
            let next = state
                .jobs
                .iter_mut()
                .filter(|job| job.state == State::Queued && job.identity.revision.repo == repo)
                .min_by_key(|job| job.candidate().is_some_and(|p| p.speculative));
            if let Some(job) = next {
                job.state = State::Running;
                return Ok(Some(job.clone()));
            }
            Ok(None)
        })
    }

    fn sealed_deploy_tip(
        &self,
        mirror: &Path,
        prior_sha: &str,
        deploy_state: Option<&Path>,
    ) -> Option<String> {
        let Some(state_path) = deploy_state else {
            if self.owner.is_none() {
                return Some(prior_sha.to_owned());
            }
            return None;
        };
        let raw = fs::read_to_string(state_path).ok()?;
        let envelope: Value = serde_json::from_str(&raw).ok()?;
        let tip = if let Some(payload_str) = envelope.get("payload").and_then(Value::as_str) {
            let payload: Value = serde_json::from_str(payload_str).ok()?;
            payload.get("tip")?.as_str()?.to_owned()
        } else {
            envelope.get("tip")?.as_str()?.to_owned()
        };
        if !lower_hex(&tip, 40) {
            return None;
        }
        vcs::git(mirror, &["merge-base", "--is-ancestor", &tip, prior_sha]).ok()?;
        Some(tip)
    }

    pub(crate) fn prior_seal(&self, r: &Revision) -> runner::PriorSeal {
        if r.scope != Scope::Landed || r.git_ref != MAIN {
            return runner::PriorSeal::default();
        }
        let Ok(repo) = self.registry.repo(&r.repo) else {
            return runner::PriorSeal::default();
        };
        let prior_job = {
            let ledger = self.ledger.lock().unwrap();
            ledger
                .jobs
                .iter()
                .rev()
                .find(|job| {
                    let prev = &job.identity.revision;
                    job.candidate().is_none()
                        && prev.repo == r.repo
                        && prev.scope == Scope::Landed
                        && prev.git_ref == MAIN
                        && prev.sha == r.prior_sha
                })
                .filter(|job| {
                    job.state == State::Passed
                        && job.identity.revision.policy_sha256 == r.policy_sha256
                })
                .cloned()
        };
        let Some(prior_job) = prior_job else {
            return runner::PriorSeal::default();
        };
        let Ok(receipt) = self.read_receipt(&prior_job) else {
            return runner::PriorSeal::default();
        };
        if receipt.payload.verdict != Verdict::Passed {
            return runner::PriorSeal::default();
        }
        let Some(artifacts) = &repo.artifacts else {
            return runner::PriorSeal {
                passed: true,
                job_id: Some(prior_job.job_id),
                deploy_kind: runner::DeployKind::Restart,
            };
        };
        let mirror = vcs::mirror_path(&self.data, &r.repo);
        let deploy_kind = match self.sealed_deploy_tip(
            &mirror,
            &r.prior_sha,
            artifacts.deploy_state.as_deref(),
        ) {
            Some(base) => vcs::git_bytes(
                &mirror,
                &["diff", "--no-renames", "--name-only", "-z", &base, &r.sha],
            )
            .ok()
            .and_then(|bytes| {
                let mut paths = Vec::new();
                for entry in bytes.split(|&b| b == 0).filter(|s| !s.is_empty()) {
                    paths.push(std::str::from_utf8(entry).ok()?);
                }
                Some(runner::classify_deploy_paths(paths, &artifacts.rules))
            })
            .unwrap_or(runner::DeployKind::Restart),
            None => runner::DeployKind::Restart,
        };
        runner::PriorSeal {
            passed: true,
            job_id: Some(prior_job.job_id),
            deploy_kind,
        }
    }

    fn build(
        &self,
        job: &Job,
        launch: impl FnOnce(u64) -> Result<()>,
    ) -> Result<Option<(String, String)>> {
        let id = &job.identity;
        let r = &id.revision;
        ensure!(self.job_current(job)?, "stale build request");
        let repo = self.registry.repo(&r.repo)?;
        let prior = job.prior(self);
        let (dir, lease) = {
            let _guard = self.admission[&r.repo].lock().unwrap();
            let preparing = job.candidate().is_some();
            if preparing {
                let current = self.ledger.lock().unwrap();
                let current = &current.jobs[(job.job_id - 1) as usize];
                ensure!(
                    current.state == State::Running && !current.stopping(),
                    "preparation stopped"
                );
            }
            runner::stage(
                &self.data,
                job.job_id,
                id,
                repo,
                self.builder,
                prior.clone(),
                preparing,
            )?
        };
        let result = launch(job.job_id);
        gc::revoke(&lease)?;
        let output = result.and_then(|()| {
            if r.scope == Scope::Landed {
                if let Some(artifacts) = &repo.artifacts {
                    return runner::seal(&self.data, job.job_id, self.builder, &prior, artifacts)
                        .map(Some);
                }
            }
            if let Some(publish) = &repo.publish {
                crate::deploy::seal(&dir, self.builder, publish)?;
            }
            Ok(None)
        });
        gc::prune(&gc::root(&self.data, &r.repo), gc::budget(repo), false)?;
        drop(lease);
        output
    }

    #[cfg(test)]
    fn finish(&self, job: &Job, result: Result<Option<(String, String)>>) -> Result<()> {
        self.finish_verified(job, result, None)
    }

    fn finish_verified(
        &self,
        job: &Job,
        result: Result<Option<(String, String)>>,
        report: Option<verdict::Envelope>,
    ) -> Result<()> {
        let r = &job.identity.revision;
        let _guard = self.admission[&r.repo].lock().unwrap();
        let current = self.job_current(job);
        let require_artifacts = self
            .registry
            .repo(&r.repo)
            .is_ok_and(|repo| repo.requires_sealed_artifacts(r.scope));
        self.mutate(|ledger| {
            let record = &mut ledger.jobs[(job.job_id - 1) as usize];
            if record.state == State::Superseded {
                return Ok(());
            }
            ensure!(
                record.state == State::Running && record.identity == job.identity,
                "job no longer running"
            );
            if record.stopping() {
                record.stopped();
                return Ok(());
            }
            if !matches!(current, Ok(true)) {
                record.state = State::Superseded;
                record.reason = "source or policy unavailable or changed".into();
                return Ok(());
            }
            let (verdict, artifacts) = match result {
                Ok(digests) => (Verdict::Passed, digests),
                Err(e) => {
                    record.failure(report.as_ref());
                    record.reason = format!("{e:#}");
                    (Verdict::Failed, None)
                }
            };
            if verdict == Verdict::Passed && self.registry.repo(&r.repo)?.verification.is_some() {
                ensure!(
                    report
                        .as_ref()
                        .is_some_and(|r| r.verdict == verdict::Outcome::Passed),
                    "missing verified verdict"
                );
            }
            let proof = Receipt::issue(
                &self.key,
                &job.identity,
                verdict,
                artifacts,
                require_artifacts,
                crate::receipt::Evidence {
                    preparation: job.binding(&self.data, verdict)?,
                    job_id: job.job_id,
                    runner_binary_sha256: self.binary.clone(),
                    gate: report,
                },
            )?;
            let path = self.path(job);
            if verdict == Verdict::Failed {
                publish_evidence(&path.with_extension("reason"), record.reason.as_bytes())?;
            }
            publish_evidence(&path, &serde_json::to_vec(&proof)?)?;
            record.state = if verdict == Verdict::Passed {
                State::Passed
            } else {
                State::Failed
            };
            Ok(())
        })
    }

    fn run_job(&self, job: &Job, launch: impl FnOnce(u64) -> Result<()>) -> Result<()> {
        let mut report = None;
        let result = self.build(job, |id| {
            let status = launch(id);
            let repo = self.registry.repo(&job.identity.revision.repo)?;
            if let Some(plan) = verdict::Plan::for_job(repo, &job.identity)? {
                let dir = self.data.join("jobs").join(id.to_string());
                let gate = verdict::verified(&dir, id, &job.identity, &plan, self.builder)?;
                let outcome = gate.verdict;
                ensure!(
                    status.is_ok() == (outcome == verdict::Outcome::Passed),
                    "worker and verdict disagree"
                );
                report = Some(gate);
                outcome.into_result()?;
            }
            status
        });
        runner::cleanup(&self.data, job.job_id)?;
        let finished = self.finish_verified(job, result, report);
        self.ready.notify_all();
        finished
    }

    pub fn schedule(self: Arc<Self>, repo: &str) -> Result<()> {
        loop {
            let state = self.ledger.lock().unwrap();
            drop(
                self.ready
                    .wait_while(state, |s| {
                        !s.jobs
                            .iter()
                            .any(|j| j.state == State::Queued && j.identity.revision.repo == repo)
                    })
                    .unwrap(),
            );
            if let Some(job) = self.claim(repo)? {
                self.run_job(&job, |id| {
                    if job.candidate().is_some() {
                        self.supervise_preparation(&job, runner::launch, runner::stop)
                    } else {
                        runner::launch(id)
                    }
                })?;
            }
        }
    }

    pub fn doctor_at(&self, repo: &str, sha: Option<&str>) -> Result<Value> {
        let cfg = self.registry.repo(repo)?;
        let (tip, policy) = if let Some(sha) = sha {
            (sha.to_owned(), self.policy_at(repo, sha)?)
        } else {
            let tip = vcs::source_tip(cfg, MAIN, self.owner)?;
            let files = vcs::verification_files(&cfg.path, &tip, self.owner)?;
            (
                tip,
                digest(&serde_json::to_vec(&(self.policy(cfg)?, files))?),
            )
        };
        Ok(json!({
            "ok": true,
            "repo": repo,
            "path": cfg.path,
            "branch": MAIN,
            "capabilities":{"prepare":true,"prepare_request":true,"prepare_cancel":true,"job_view":true,
                "prepare_parallel":false,"prepare_max_concurrency":1},
            "sha": tip,
            "policy_sha256": policy,
            "verification_policy_sha256": policy,
            "runner_binary_sha256": self.binary,
            "sandbox_abi_version": verdict::ABI,
            "structured_verdict": cfg.verification.is_some(),
            "network_fetch": cfg.network_fetch.is_some(),
            "workflow": cfg.workflow
        }))
    }
}

#[cfg(test)]
mod tests;
