mod planes;
mod preparation;
use crate::config::{
    atomic, digest, hash_file, publish_evidence, read_json, trusted_ancestor, trusted_owned,
    Registry, Repo, RuntimeLayout, TrustMode, MAIN,
};
#[cfg(test)]
use crate::config::{BIN, ETC};
use crate::receipt::{
    load_key_for_uid, load_legacy_pubkeys, load_pubkey_file, lower_hex,
    verify_plane2_authorization, Identity, LegacyPubkey, Plane2Authorization, Receipt, Revision,
    Scope, Verdict, VerifiedWith,
};
use crate::{gc, runner, vcs, verdict};
use anyhow::{ensure, Context, Result};
pub(crate) use planes::{apply_minimal_systemd_manager_env, plane1_systemd_run_available};
pub use planes::{
    plane1_scope_unit_name, plane1_slice_argv, plane2_slice_argv, run_plane2_in_release_slice,
    MonotoneRepairTracker, RepairProgress, LAND_SLICE, RELEASE_SLICE,
};
pub use preparation::{Attempt, Prepare};
use preparation::{Disposition, Preparation};
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CommitProvenance {
    pub author_provenance_json: Option<String>,
    pub integrator_provenance_json: Option<String>,
    pub provenance_status: String,
}

impl CommitProvenance {
    fn unknown() -> Self {
        Self {
            author_provenance_json: None,
            integrator_provenance_json: None,
            provenance_status: "unknown".to_owned(),
        }
    }
}

fn parse_trailer_line(line: &str) -> Option<(String, &str)> {
    let (raw_key, raw_val) = line.split_once(':')?;
    if raw_key.is_empty()
        || !raw_key.as_bytes()[0].is_ascii_alphabetic()
        || !raw_key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return None;
    }
    let val = raw_val.trim();
    if val.is_empty() {
        return None;
    }
    Some((raw_key.to_ascii_lowercase(), val))
}

pub(crate) fn parse_commit_provenance(message: &str) -> CommitProvenance {
    let mut lines: Vec<&str> = message.lines().collect();
    while lines.last().is_some_and(|l| l.trim().is_empty()) {
        lines.pop();
    }
    if lines.len() <= 1 {
        return CommitProvenance::unknown();
    }
    let mut para_start = lines.len() - 1;
    while para_start > 0 && !lines[para_start - 1].trim().is_empty() {
        para_start -= 1;
    }
    if para_start == 0 {
        return CommitProvenance::unknown();
    }

    let mut trailers = Vec::new();
    for &line in lines[para_start..].iter().rev() {
        match parse_trailer_line(line) {
            Some(pair) => trailers.push(pair),
            None => break,
        }
    }
    if trailers.is_empty() {
        return CommitProvenance::unknown();
    }

    let mut author = BTreeMap::<&'static str, String>::new();
    let mut integrator = BTreeMap::<&'static str, String>::new();
    for (key, value) in trailers {
        match key.as_str() {
            "author-agent" => {
                author.entry("agent").or_insert_with(|| value.to_owned());
            }
            "author-model" => {
                author.insert("model", value.to_owned());
            }
            "model" => {
                author.entry("model").or_insert_with(|| value.to_owned());
            }
            "harness" => {
                author.entry("harness").or_insert_with(|| value.to_owned());
                author.entry("agent").or_insert_with(|| value.to_owned());
            }
            "session" => {
                author.entry("session").or_insert_with(|| value.to_owned());
            }
            "parent-session" => {
                author
                    .entry("parent_session")
                    .or_insert_with(|| value.to_owned());
            }
            "actor-kind" => {
                author
                    .entry("actor_kind")
                    .or_insert_with(|| value.to_owned());
            }
            "agent-role" => {
                author
                    .entry("agent_role")
                    .or_insert_with(|| value.to_owned());
            }
            "task" => {
                author.entry("task").or_insert_with(|| value.to_owned());
            }
            "project" => {
                author.entry("project").or_insert_with(|| value.to_owned());
            }
            "integrator-agent" => {
                integrator
                    .entry("agent")
                    .or_insert_with(|| value.to_owned());
            }
            "integrator-model" => {
                integrator
                    .entry("model")
                    .or_insert_with(|| value.to_owned());
            }
            "integrator-session" => {
                integrator
                    .entry("session")
                    .or_insert_with(|| value.to_owned());
            }
            _ => {}
        }
    }

    let author_provenance_json = if author.is_empty() {
        None
    } else {
        serde_json::to_string(&author).ok()
    };
    let integrator_provenance_json = if integrator.is_empty() {
        None
    } else {
        serde_json::to_string(&integrator).ok()
    };
    let provenance_status = if author_provenance_json.is_some() {
        "trailer".to_owned()
    } else {
        "unknown".to_owned()
    };

    CommitProvenance {
        author_provenance_json,
        integrator_provenance_json,
        provenance_status,
    }
}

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kind: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prepare_detail: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cancelled: Option<bool>,
}

impl Job {
    pub(crate) fn is_legacy_prepare(&self) -> bool {
        self.kind
            .as_ref()
            .and_then(Value::as_object)
            .is_some_and(|obj| obj.contains_key("prepare"))
    }

    pub(crate) fn is_prepare_candidate(&self) -> bool {
        self.candidate().is_some() || self.is_legacy_prepare()
    }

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

    fn authenticate(
        &self,
        data: &Path,
        registry: &Registry,
        public: &[u8],
        legacy_pubkeys: &[LegacyPubkey],
    ) -> Result<Receipt> {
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
        let binding = self.binding(data, signed.payload.verdict)?;
        signed.verify_with_keys(
            Some(public),
            legacy_pubkeys,
            &self.identity,
            require_artifacts,
            binding.as_deref(),
        )?;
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
            if job.is_legacy_prepare() {
                continue;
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
                    original.is_some_and(|first| !first.is_prepare_candidate()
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
                    && (revision.git_ref == MAIN
                        || (job.preparation.is_none() && revision.git_ref == "refs/heads/master"))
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
            !job.is_prepare_candidate()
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
            !job.is_prepare_candidate()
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
            kind: None,
            prepare_detail: None,
            cancelled: None,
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
    pub etc: PathBuf,
    pub bin: PathBuf,
    pub trust_mode: TrustMode,
    pub registry: Registry,
    key: Ed25519KeyPair,
    legacy_pubkeys: Vec<LegacyPubkey>,
    pub owner: Option<u32>,
    pub builder: u32,
    binary: String,
    admission: std::collections::BTreeMap<String, Mutex<()>>,
    ledger: Mutex<Ledger>,
    ready: Condvar,
    conveyor_lock: Mutex<()>,
    release_lock: Mutex<()>,
    pub store: Arc<crate::store::Store>,
    pub events: Arc<crate::store::EventBus>,
}

struct Installation {
    layout: RuntimeLayout,
    registry: Registry,
    key: Ed25519KeyPair,
    legacy_pubkeys: Vec<LegacyPubkey>,
    owner: u32,
    builder: u32,
    binary: String,
}

fn check_installed_binary(bin: &Path, expected_uid: u32) -> Result<()> {
    trusted_owned(bin, false, expected_uid)?;
    let binary = fs::metadata(bin)?;
    let active = fs::metadata("/proc/self/exe")?;
    ensure!(
        binary.dev() == active.dev() && binary.ino() == active.ino(),
        "installed worker changed, restart coordinator"
    );
    Ok(())
}

impl Installation {
    fn read_layout(layout: RuntimeLayout) -> Result<Self> {
        let expected_uid = layout.expected_uid();
        let data = &layout.data;
        let etc = &layout.etc;
        for dir in [
            etc.as_path(),
            data.as_path(),
            &data.join("jobs"),
            &data.join("mirrors"),
            &data.join("receipts"),
            &data.join("cache"),
            &data.join("cache/targets"),
        ] {
            trusted_owned(dir, true, expected_uid)?;
        }
        let config = etc.join("repos.toml");
        trusted_owned(&config, false, expected_uid)?;
        for dir in layout.bin.ancestors().skip(1) {
            trusted_ancestor(dir, expected_uid)?;
        }
        check_installed_binary(&layout.bin, expected_uid)?;
        let registry = Registry::read(&config)?;
        let (owner, builder) = registry.resolve_accounts(layout.mode)?;
        registry.check_sources(&registry.resolved_source_root()?)?;
        for repo in registry.repos.values() {
            if let Some(fetch) = &repo.network_fetch {
                fetch.check_helper()?;
            }
            if let Some(policy) = &repo.verification {
                policy.compiler_hash(layout.mode == TrustMode::Root)?;
            }
            vcs::source_tip(repo, MAIN, Some(owner))?;
        }
        Ok(Self {
            registry,
            key: load_key_for_uid(etc, expected_uid)?,
            legacy_pubkeys: load_legacy_pubkeys(etc, Some(expected_uid))?,
            owner,
            builder,
            binary: hash_file(Path::new("/proc/self/exe"))?,
            layout,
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
                if job.is_legacy_prepare() {
                    audit.skipped_legacy_prepare += 1;
                    continue;
                }
                if self.registry.repo(&job.identity.revision.repo).is_err() {
                    audit.skipped_unregistered += 1;
                    continue;
                }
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
                            .authenticate(
                                data,
                                &self.registry,
                                self.key.public_key().as_ref(),
                                &self.legacy_pubkeys,
                            )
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
    #[serde(skip_serializing_if = "is_zero")]
    skipped_legacy_prepare: usize,
    #[serde(skip_serializing_if = "is_zero")]
    skipped_unregistered: usize,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

impl Engine {
    pub fn preflight(receipts: bool) -> Result<Value> {
        let layout = RuntimeLayout::resolve()?;
        let data = layout.data.clone();
        Installation::read_layout(layout)?.inspect(&data, receipts)
    }

    pub fn production_with_layout(layout: RuntimeLayout) -> Result<Self> {
        let install = Installation::read_layout(layout)?;
        Self::open_configured(
            &install.layout.data,
            install.layout.etc,
            install.layout.bin,
            install.layout.mode,
            install.registry,
            install.key,
            install.legacy_pubkeys,
            Some(install.owner),
            install.builder,
            install.binary,
        )
    }

    #[cfg(test)]
    pub fn open(
        data: &Path,
        registry: Registry,
        key: Ed25519KeyPair,
        owner: Option<u32>,
        builder: u32,
        binary: String,
    ) -> Result<Self> {
        Self::open_configured(
            data,
            PathBuf::from(ETC),
            PathBuf::from(BIN),
            TrustMode::Root,
            registry,
            key,
            Vec::new(),
            owner,
            builder,
            binary,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn open_configured(
        data: &Path,
        etc: PathBuf,
        bin: PathBuf,
        trust_mode: TrustMode,
        registry: Registry,
        key: Ed25519KeyPair,
        legacy_pubkeys: Vec<LegacyPubkey>,
        owner: Option<u32>,
        builder: u32,
        binary: String,
    ) -> Result<Self> {
        let ledger = Ledger::read(data)?;
        let store = Arc::new(crate::store::Store::open(&crate::store::db_path(data))?);
        let events = Arc::new(crate::store::EventBus::new(store.max_event_seq()?));
        let admission = registry
            .repos
            .keys()
            .map(|name| (name.clone(), Mutex::new(())))
            .collect();
        let engine = Self {
            data: data.to_owned(),
            etc,
            bin,
            trust_mode,
            registry,
            key,
            legacy_pubkeys,
            owner,
            builder,
            binary,
            ledger: Mutex::new(ledger),
            admission,
            ready: Condvar::new(),
            conveyor_lock: Mutex::new(()),
            release_lock: Mutex::new(()),
            store,
            events,
        };
        engine.reconcile()?;
        let _ = crate::wt::sweep_stale_ephemerals(&engine.registry, None, false);
        let _ = engine.reconcile_publishing_waves();
        if engine.owner.is_some() {
            for repo in engine.registry.repos.keys() {
                gc::recover(&gc::root(&engine.data, repo))?;
            }
        }
        engine.refresh_policies()?;
        Ok(engine)
    }

    pub fn audit_history(
        data_dir: &Path,
        etc_dir: &Path,
        extra_legacy_pubkeys: &[PathBuf],
    ) -> Result<(Value, bool)> {
        let ledger = Ledger::read(data_dir)?;
        let active_pub_path = etc_dir.join("ci-signer.pub");
        let active_pubkey = if active_pub_path.try_exists()? {
            Some(load_pubkey_file(&active_pub_path, None)?)
        } else {
            None
        };
        let mut legacy = load_legacy_pubkeys(etc_dir, None)?;
        for path in extra_legacy_pubkeys {
            let bytes = load_pubkey_file(path, None)?;
            if !legacy.iter().any(|k| k.bytes == bytes) {
                legacy.push(LegacyPubkey {
                    path: path.clone(),
                    bytes,
                });
            }
        }
        ensure!(
            active_pubkey.is_some() || !legacy.is_empty(),
            "no trusted public keys found in {} or via --legacy-pubkey",
            etc_dir.display()
        );

        let mut repos_seen = std::collections::BTreeSet::new();
        let mut jobs_by_id = std::collections::BTreeMap::new();
        for job in &ledger.jobs {
            repos_seen.insert(job.identity.revision.repo.clone());
            jobs_by_id.insert(job.job_id, job);
        }
        for landing in &ledger.landings {
            repos_seen.insert(landing.repo.clone());
        }

        let mut receipt_files: Vec<(String, PathBuf)> = Vec::new();
        let receipts_dir = data_dir.join("receipts");
        if receipts_dir.try_exists()? {
            let mut repo_dirs = Vec::new();
            for entry in fs::read_dir(&receipts_dir)? {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    let repo = entry.file_name().to_string_lossy().into_owned();
                    repos_seen.insert(repo.clone());
                    repo_dirs.push((repo, entry.path()));
                }
            }
            repo_dirs.sort_by(|a, b| a.0.cmp(&b.0));
            for (repo, dir) in repo_dirs {
                let mut files = Vec::new();
                for item in fs::read_dir(&dir)? {
                    let item = item?;
                    let path = item.path();
                    if path.extension().and_then(|s| s.to_str()) == Some("json") {
                        files.push(path);
                    }
                }
                files.sort();
                for path in files {
                    receipt_files.push((repo.clone(), path));
                }
            }
        }

        let mut receipts_total = 0usize;
        let mut receipts_verified_active = 0usize;
        let mut receipts_verified_legacy = 0usize;
        let mut receipts_failed = 0usize;
        let mut failures: Vec<Value> = Vec::new();
        let mut verified_jobs = std::collections::BTreeSet::new();

        for (repo, path) in receipt_files {
            receipts_total += 1;
            let verify_one = || -> Result<(u64, VerifiedWith)> {
                let stem = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .context("invalid receipt filename")?;
                let job_id: u64 = stem.parse().context("non-numeric receipt job_id")?;
                let job = jobs_by_id
                    .get(&job_id)
                    .copied()
                    .with_context(|| format!("orphan receipt for unknown job {job_id}"))?;
                ensure!(
                    job.identity.revision.repo == repo,
                    "receipt repo directory {repo} disagrees with ledger repo {}",
                    job.identity.revision.repo
                );
                let meta = path.symlink_metadata()?;
                ensure!(
                    meta.is_file() && meta.nlink() == 1 && meta.mode() & 0o777 == 0o600,
                    "untrusted receipt metadata on {}",
                    path.display()
                );
                let raw = fs::read(&path)?;
                let signed: Receipt = serde_json::from_slice(&raw)?;
                ensure!(
                    serde_json::from_slice::<Value>(&raw)? == serde_json::to_value(&signed)?,
                    "invalid receipt shape"
                );
                let require_artifacts =
                    signed.payload.rust_sha256.is_some() || signed.payload.web_sha256.is_some();
                let verified_with = signed.verify_with_keys(
                    active_pubkey.as_deref(),
                    &legacy,
                    &job.identity,
                    require_artifacts,
                    None,
                )?;
                ensure!(
                    (signed.payload.verdict == Verdict::Passed) == (job.state == State::Passed),
                    "receipt verdict disagrees with ledger state for job {job_id}"
                );
                ensure!(
                    signed.payload.job_id.is_none_or(|id| id == job.job_id),
                    "receipt job_id mismatch for job {job_id}"
                );
                Ok((job_id, verified_with))
            };
            match verify_one() {
                Ok((job_id, VerifiedWith::Active)) => {
                    receipts_verified_active += 1;
                    verified_jobs.insert(job_id);
                }
                Ok((job_id, VerifiedWith::Legacy(_))) => {
                    receipts_verified_legacy += 1;
                    verified_jobs.insert(job_id);
                }
                Err(err) => {
                    receipts_failed += 1;
                    failures.push(json!({
                        "repo": repo,
                        "path": path,
                        "error": format!("{err:#}"),
                    }));
                }
            }
        }

        let passed_jobs_missing_receipt = ledger
            .jobs
            .iter()
            .filter(|job| {
                job.state == State::Passed
                    && !job.is_prepare_candidate()
                    && !verified_jobs.contains(&job.job_id)
            })
            .count();

        let ok = receipts_failed == 0 && passed_jobs_missing_receipt == 0;
        let report = json!({
            "ok": ok,
            "data_dir": data_dir,
            "etc_dir": etc_dir,
            "active_pubkey_loaded": active_pubkey.is_some(),
            "legacy_pubkeys_loaded": legacy.len(),
            "jobs_total": ledger.jobs.len(),
            "landings_total": ledger.landings.len(),
            "receipts_total": receipts_total,
            "receipts_verified_active": receipts_verified_active,
            "receipts_verified_legacy": receipts_verified_legacy,
            "receipts_failed": receipts_failed,
            "passed_jobs_missing_receipt": passed_jobs_missing_receipt,
            "repos_seen": repos_seen.into_iter().collect::<Vec<_>>(),
            "failures": failures,
        });
        Ok((report, ok))
    }

    fn policy(&self, repo: &Repo) -> Result<String> {
        let compiler = repo
            .verification
            .as_ref()
            .map(|v| v.compiler_hash(self.owner.is_some() && self.trust_mode == TrustMode::Root))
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
        let signed = job.authenticate(
            &self.data,
            &self.registry,
            self.key.public_key().as_ref(),
            &self.legacy_pubkeys,
        )?;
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
                if !publish.dirs.is_empty() || !publish.required_files.is_empty() {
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
            let expected_uid = self.trust_mode.expected_uid();
            let path = self.etc.join("repos.toml");
            trusted_owned(&path, false, expected_uid)?;
            let current = Registry::read(&path)?;
            ensure!(
                serde_json::to_vec(current.repo(&r.repo)?)? == serde_json::to_vec(repo)?,
                "installed policy changed, restart coordinator"
            );
            check_installed_binary(&self.bin, expected_uid)?;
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
        if let Ok(seq) = self.store.emit_event(
            &landing.repo,
            "landing.recorded",
            &json!({
                "repo": landing.repo,
                "before": landing.before,
                "after": landing.after,
                "job_id": landing.job_id,
            }),
            false,
        ) {
            self.events.publish(seq);
        }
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
                    !job.is_prepare_candidate()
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
                if !publish.dirs.is_empty() || !publish.required_files.is_empty() {
                    crate::deploy::seal(&dir, self.builder, publish)?;
                }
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

    fn resolve_diff_context(&self, repo: &str, git_sha: &str) -> (String, Option<String>) {
        match self.store.find_submission_for_sha(repo, git_sha) {
            Ok(Some((sub_id, wave_id))) if !sub_id.trim().is_empty() => (sub_id, wave_id),
            _ => (format!("sha:{git_sha}"), None),
        }
    }

    fn read_commit_provenance(&self, repo: &str, sha: &str) -> CommitProvenance {
        let mirror = vcs::mirror_path(&self.data, repo);
        let msg = vcs::commit_message(&mirror, sha).ok().or_else(|| {
            self.registry
                .repo(repo)
                .ok()
                .and_then(|cfg| vcs::commit_message(&cfg.path, sha).ok())
        });
        match msg {
            Some(body) => parse_commit_provenance(&body),
            None => CommitProvenance::unknown(),
        }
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
        let (diff_id, _) = self.resolve_diff_context(&r.repo, &r.sha);
        let provenance = self.read_commit_provenance(&r.repo, &r.sha);
        let full_gate = r.scope == Scope::Landed && !job.prior(self).passed;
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
            let now_ms = crate::config::now_ms();
            let mode_str = match report.as_ref() {
                Some(gate) => gate.resolved_mode(full_gate),
                None => match r.scope {
                    Scope::Landed => "full",
                    Scope::Review => "review",
                },
            };
            let verdict_blob_sha256 = report.as_ref().and_then(|g| g.blob_sha256().ok());
            let plane1_stage_summary_json = report
                .as_ref()
                .and_then(|g| g.plane1_stage_summary_json(now_ms).ok())
                .unwrap_or_else(|| "{}".to_owned());
            let work_units_json = report
                .as_ref()
                .and_then(|g| g.work_units_json().ok())
                .unwrap_or_else(|| "[]".to_owned());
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
            let proof_bytes = serde_json::to_vec(&proof)?;
            let path = self.path(job);
            if verdict == Verdict::Failed {
                publish_evidence(&path.with_extension("reason"), record.reason.as_bytes())?;
            }
            publish_evidence(&path, &proof_bytes)?;
            record.state = if verdict == Verdict::Passed {
                State::Passed
            } else {
                State::Failed
            };
            let receipt_sha256 = digest(&proof_bytes);
            let verdict_str = match verdict {
                Verdict::Passed => "passed",
                Verdict::Failed => "failed",
            };
            if let Ok(seq) = self.store.index_receipt(&crate::store::ReceiptIndexInput {
                receipt_sha256,
                diff_id: Some(diff_id.clone()),
                repo: r.repo.clone(),
                git_sha: r.sha.clone(),
                tree_sha: r.tree.clone(),
                prior_sha: r.prior_sha.clone(),
                job_id: job.job_id,
                run_id: job.identity.run_id,
                attempt: job.identity.attempt,
                mode: mode_str.to_owned(),
                verdict: verdict_str.to_owned(),
                runner_binary_sha256: self.binary.clone(),
                verification_policy_sha256: r.policy_sha256.clone(),
                author_provenance_json: provenance.author_provenance_json.clone(),
                integrator_provenance_json: provenance.integrator_provenance_json.clone(),
                provenance_status: Some(provenance.provenance_status.clone()),
                issued_ms: now_ms,
                verified_ms: Some(now_ms),
                verdict_blob_sha256,
                plane1_stage_summary_json,
                work_units_json,
            }) {
                self.events.publish(seq);
            }
            Ok(())
        })
    }

    pub fn land_status(&self, repo: Option<&str>) -> Result<Value> {
        let ro = self.store.open_readonly()?;
        crate::land::status_ro(Some(&ro), repo)
    }

    pub fn land_submit(&self, args: &crate::land::LandSubmitArgs) -> Result<Value> {
        crate::land::submit(&self.store, Some(&self.events), &self.registry, args)
    }

    pub fn land_cancel(&self, args: &crate::land::LandCancelArgs) -> Result<Value> {
        crate::land::cancel(&self.store, Some(&self.events), args)
    }

    pub fn land_pause(&self, repo: &str, reason: Option<&str>) -> Result<Value> {
        let (name, _) = self.registry.resolve(repo)?;
        crate::land::pause(&self.store, Some(&self.events), name, reason)
    }

    pub fn land_resume(&self, repo: &str) -> Result<Value> {
        let (name, _) = self.registry.resolve(repo)?;
        crate::land::resume(&self.store, Some(&self.events), name)
    }

    pub fn breaker_trip(&self, args: &crate::land::BreakerTripArgs) -> Result<Value> {
        let (name, _) = self.registry.resolve(&args.repo)?;
        let out = crate::land::trip_breaker(
            &self.store,
            Some(&self.events),
            name,
            &args.culprit_sha,
            &args.footprint,
            &args.reason,
        )?;
        let _ = self.emit_alert(name, "release_breaker_tripped", &out["breaker"]);
        Ok(out)
    }

    pub fn breaker_list(&self, repo: Option<&str>, active_only: bool) -> Result<Value> {
        let ro = self.store.open_readonly()?;
        crate::land::list_breakers_ro(Some(&ro), repo, active_only)
    }

    pub fn release_status(&self, args: &crate::land::ReleaseStatusArgs) -> Result<Value> {
        let resolved_repo = match &args.repo {
            Some(raw) => Some(self.registry.resolve(raw)?.0.to_owned()),
            None => None,
        };
        let ro = self.store.open_readonly()?;
        crate::land::release_status_ro(
            Some(&ro),
            resolved_repo.as_deref(),
            args.release_id.as_deref(),
        )
    }

    pub fn release_cancel(&self, args: &crate::land::ReleaseCancelArgs) -> Result<Value> {
        let mut resolved = args.clone();
        if let Some(raw) = &args.repo {
            resolved.repo = Some(self.registry.resolve(raw)?.0.to_owned());
        }
        crate::land::release_cancel(&self.store, Some(&self.events), &resolved)
    }

    pub fn release_rollback(&self, args: &crate::land::ReleaseRollbackArgs) -> Result<Value> {
        let mut resolved = args.clone();
        if let Some(raw) = &args.repo {
            resolved.repo = Some(self.registry.resolve(raw)?.0.to_owned());
        }
        crate::land::release_rollback(&self.store, Some(&self.events), &self.registry, &resolved)
    }

    pub(crate) fn dispatch_alert_cmd(&self, repo_name: &str, event_kind: &str, payload: &Value) {
        let Ok(repo_cfg) = self.registry.repo(repo_name) else {
            return;
        };
        let alert_cmd = self.registry.effective_alert_cmd(repo_cfg);
        if alert_cmd.is_empty() {
            return;
        }
        let payload_str = serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_owned());
        if let Err(err) = crate::config::run_declarative_hook(
            "alert_cmd",
            alert_cmd,
            &repo_cfg.path,
            &[
                ("LOCAL_CI_REPO", repo_name.to_owned()),
                ("LOCAL_CI_ALERT_KIND", event_kind.to_owned()),
                ("LOCAL_CI_ALERT_PAYLOAD", payload_str),
            ],
        ) {
            eprintln!("local-ci alert_cmd warning ({event_kind}): {err:#}");
        }
    }

    pub(crate) fn emit_alert(
        &self,
        repo_name: &str,
        event_kind: &str,
        payload: &Value,
    ) -> Result<u64> {
        let seq = self
            .store
            .emit_event(repo_name, event_kind, payload, false)?;
        self.events.publish(seq);
        self.dispatch_alert_cmd(repo_name, event_kind, payload);
        Ok(seq)
    }

    pub fn public_key(&self) -> &[u8] {
        self.key.public_key().as_ref()
    }

    /// Cryptographic Plane 2 release verification: accepts ONLY a valid `verdict == passed`
    /// Landed receipt OR an unexpired exact-SHA `V-04-BREAK-GLASS` exception.
    pub fn verify_plane2_release(&self, repo: &str, sha: &str) -> Result<Plane2Authorization> {
        self.verify_plane2_release_at(repo, sha, crate::config::now())
    }

    pub fn verify_plane2_release_at(
        &self,
        repo: &str,
        sha: &str,
        at_unix_secs: u64,
    ) -> Result<Plane2Authorization> {
        let repo_cfg = self.registry.repo(repo)?;
        ensure!(lower_hex(sha, 40), "expected lowercase 40-char commit SHA");
        let query = Selector {
            repo: repo.to_owned(),
            scope: Scope::Landed,
            git_ref: MAIN.to_owned(),
            sha: Some(sha.to_owned()),
            prior_sha: None,
        };
        let landed_job = self
            .ledger
            .lock()
            .unwrap()
            .find(&query)
            .filter(|j| j.state == State::Passed)
            .cloned();
        let landed_receipt = landed_job.as_ref().and_then(|job| {
            self.read_receipt(job)
                .ok()
                .map(|r| (r, job.identity.clone()))
        });
        let require_artifacts = repo_cfg.requires_sealed_artifacts(Scope::Landed);
        let bg_receipts = crate::break_glass::load_exception_receipts(&self.store, repo, sha)?;
        let landed_ref = landed_receipt
            .as_ref()
            .map(|(r, id)| (r, id, require_artifacts));
        verify_plane2_authorization(
            repo,
            sha,
            self.key.public_key().as_ref(),
            &self.legacy_pubkeys,
            landed_ref,
            &bg_receipts,
            at_unix_secs,
        )
    }

    /// Record each registered repository's current `refs/heads/main` SHA so the periodic
    /// background reconciler does not backfill historical unverified repos on daemon startup.
    pub fn snapshot_main_tips(&self) -> BTreeMap<String, String> {
        let mut tips = BTreeMap::new();
        for (name, repo_cfg) in &self.registry.repos {
            if let Ok(sha) = vcs::read_git_ref_main(&repo_cfg.path) {
                tips.insert(name.clone(), sha);
            }
        }
        tips
    }

    /// Return registered repositories whose `refs/heads/main` changed since the last observed
    /// baseline, updating `baselines` in place.
    pub fn changed_main_tips(&self, baselines: &mut BTreeMap<String, String>) -> Vec<String> {
        let mut changed = Vec::new();
        for (name, repo_cfg) in &self.registry.repos {
            let Ok(sha) = vcs::read_git_ref_main(&repo_cfg.path) else {
                continue;
            };
            if baselines.get(name).map(String::as_str) != Some(sha.as_str()) {
                baselines.insert(name.clone(), sha);
                changed.push(name.clone());
            }
        }
        changed
    }

    /// Reconcile registered repositories' `.git/refs/heads/main` + `packed-refs`.
    /// When `main` advances without a valid verified Landed receipt or unexpired exact-SHA
    /// `V-04-BREAK-GLASS` exception, emits `unsigned_main_advance` on `local-ci.db`/push bus
    /// AND automatically enqueues a Landed CI job for that tip.
    pub fn reconcile_refs(&self, target_repo: Option<&str>) -> Result<Value> {
        let repo_names: Vec<String> = match target_repo {
            Some(raw) => {
                let (name, _) = self.registry.resolve(raw)?;
                vec![name.to_owned()]
            }
            None => self.registry.repos.keys().cloned().collect(),
        };
        let mut results = Vec::new();
        let mut unsigned_detected = 0usize;
        for name in repo_names {
            let repo_cfg = self.registry.repo(&name)?;
            let tip = match vcs::read_git_ref_main(&repo_cfg.path) {
                Ok(sha) => sha,
                Err(_) => vcs::source_tip(repo_cfg, MAIN, self.owner)?,
            };
            if let Ok(auth) = self.verify_plane2_release(&name, &tip) {
                let status = match auth {
                    Plane2Authorization::PassedReceipt { .. } => "verified",
                    Plane2Authorization::BreakGlassException { .. } => "break_glass",
                };
                results.push(json!({
                    "repo": name,
                    "tip": tip,
                    "status": status,
                    "authorization": auth,
                }));
                continue;
            }

            let ro = self.store.open_readonly()?;
            if ro.has_publishing_intent_for_sha(&name, &tip)? {
                results.push(json!({
                    "repo": name,
                    "tip": tip,
                    "status": "publishing_in_flight",
                }));
                continue;
            }
            if ro.has_landed_wave_for_sha(&name, &tip)? {
                results.push(json!({
                    "repo": name,
                    "tip": tip,
                    "status": "verified",
                }));
                continue;
            }

            let (already_landed, prior_landing_tip) = {
                let ledger = self.ledger.lock().unwrap();
                let mut repo_landings = ledger.landings.iter().filter(|l| l.repo == name);
                let mut found = false;
                let mut last_after = None;
                for entry in repo_landings.by_ref() {
                    if entry.after == tip {
                        found = true;
                    }
                    last_after = Some(entry.after.clone());
                }
                (found, last_after)
            };

            if already_landed {
                let query = Selector {
                    repo: name.clone(),
                    scope: Scope::Landed,
                    git_ref: MAIN.to_owned(),
                    sha: Some(tip.clone()),
                    prior_sha: None,
                };
                let job_state = self.ledger.lock().unwrap().find(&query).map(|j| j.state);
                results.push(json!({
                    "repo": name,
                    "tip": tip,
                    "status": "tracked_unverified",
                    "job_state": job_state,
                }));
                continue;
            }

            // Suppress duplicate unsigned_main_advance outbox noise when the same (repo, tip)
            // was already reported (e.g., discontinuous history / root commit).
            if ro.has_unsigned_main_event_for_sha(&name, &tip)? {
                results.push(json!({
                    "repo": name,
                    "tip": tip,
                    "status": "unsigned_already_reported",
                }));
                continue;
            }
            drop(ro);

            unsigned_detected += 1;
            let (before_opt, pub_mode) = match prior_landing_tip {
                Some(prev) if prev != tip => (Some(prev), Publication::CurrentMain),
                _ => match vcs::rev(&repo_cfg.path, &format!("{tip}^1")) {
                    Ok(parent) => (Some(parent), Publication::Bootstrap),
                    Err(_) => (None, Publication::Bootstrap),
                },
            };

            let (enqueued_job_id, enqueue_error) = match &before_opt {
                Some(before) => {
                    match self.record_landing(name.clone(), before.clone(), tip.clone(), pub_mode) {
                        Ok(landing) => (Some(landing.job_id), None),
                        Err(err) => (None, Some(format!("{err:#}"))),
                    }
                }
                None => (
                    None,
                    Some("cannot establish prior commit for root commit".to_owned()),
                ),
            };

            let event_payload = json!({
                "repo": name,
                "git_ref": MAIN,
                "tip": tip,
                "prior_sha": before_opt,
                "enqueued_job_id": enqueued_job_id,
                "enqueue_error": enqueue_error,
            });
            let event_seq =
                self.store
                    .emit_event(&name, "unsigned_main_advance", &event_payload, false)?;
            self.events.publish(event_seq);

            results.push(json!({
                "repo": name,
                "tip": tip,
                "prior_sha": before_opt,
                "status": "unsigned_main_advance",
                "enqueued_job_id": enqueued_job_id,
                "enqueue_error": enqueue_error,
                "event_seq": event_seq,
            }));
        }
        Ok(json!({
            "ok": unsigned_detected == 0,
            "unsigned_detected": unsigned_detected,
            "repos": results,
        }))
    }

    pub fn break_glass_desktop(
        &self,
        args: &crate::break_glass::BreakGlassDesktopArgs,
        caller_pid: u32,
        caller_uid: u32,
        authorizer: &dyn crate::break_glass::DesktopAuthorizer,
    ) -> Result<Value> {
        let (name, _) = self.registry.resolve(&args.repo)?;
        let req = crate::break_glass::AuthorizationRequest {
            repo: name.to_owned(),
            sha: args.sha.clone(),
            reason: args.reason.clone(),
            ttl_secs: args.ttl_secs,
            caller_pid,
            caller_uid,
        };
        let out = crate::break_glass::execute_desktop_break_glass(
            &self.store,
            Some(&self.events),
            &self.key,
            authorizer,
            &req,
        )?;
        self.dispatch_alert_cmd(name, "break_glass_executed", &out);
        Ok(out)
    }

    pub fn break_glass_challenge(
        &self,
        args: &crate::break_glass::BreakGlassChallengeArgs,
    ) -> Result<Value> {
        let (name, _) = self.registry.resolve(&args.repo)?;
        let passkeys = crate::break_glass::PasskeysConfig::read_trusted(
            &self.etc,
            self.trust_mode.expected_uid(),
        )?;
        crate::break_glass::issue_webauthn_challenge(
            &self.store,
            &passkeys,
            name,
            &args.sha,
            &args.reason,
            args.ttl_secs,
            crate::config::now(),
        )
    }

    pub fn break_glass_verify(
        &self,
        challenge_id: &str,
        assertion: &crate::break_glass::WebAuthnAssertion,
    ) -> Result<Value> {
        let passkeys = crate::break_glass::PasskeysConfig::read_trusted(
            &self.etc,
            self.trust_mode.expected_uid(),
        )?;
        let verifier = crate::break_glass::Fido2WebAuthnVerifier;
        let out = crate::break_glass::execute_webauthn_verify(
            &self.store,
            Some(&self.events),
            &self.key,
            &crate::break_glass::WebAuthnVerifyInput {
                passkeys: &passkeys,
                verifier: &verifier,
                challenge_id,
                assertion,
                now_secs: crate::config::now(),
            },
        )?;
        if let Some(repo_name) = out["repo"].as_str() {
            self.dispatch_alert_cmd(repo_name, "break_glass_executed", &out);
        }
        Ok(out)
    }

    pub fn break_glass_list(
        &self,
        repo: Option<&str>,
        sha: Option<&str>,
        active_only: bool,
    ) -> Result<Value> {
        let resolved_repo = match repo {
            Some(raw) => Some(self.registry.resolve(raw)?.0.to_owned()),
            None => None,
        };
        let ro = self.store.open_readonly()?;
        crate::break_glass::list_exceptions_ro(
            Some(&ro),
            resolved_repo.as_deref(),
            sha,
            active_only,
        )
    }

    fn run_job(&self, job: &Job, launch: impl FnOnce(u64) -> Result<()>) -> Result<()> {
        let started_ms = crate::config::now_ms();
        let started = std::time::Instant::now();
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
        let ended_ms = crate::config::now_ms();
        let wall_ms = started.elapsed().as_millis() as u64;
        let (diff_id, wave_id) =
            self.resolve_diff_context(&job.identity.revision.repo, &job.identity.revision.sha);
        let (cpu_user_ms, peak_rss_bytes, cache_hits) = report
            .as_ref()
            .map(verdict::Envelope::resource_totals)
            .unwrap_or((None, None, None));
        let work_units_json = report
            .as_ref()
            .and_then(|g| g.work_units_json().ok())
            .unwrap_or_else(|| "[]".to_owned());
        let replay_token = report
            .as_ref()
            .and_then(|g| g.replay_token().map(str::to_owned))
            .unwrap_or_else(|| job.identity.revision.sha.clone());
        let _ = self.store.insert_stage_span(&crate::store::StageSpanInput {
            span_id: format!("job-{}-verify", job.job_id),
            job_id: Some(job.job_id),
            repo: job.identity.revision.repo.clone(),
            diff_id: Some(diff_id),
            wave_id,
            release_id: None,
            plane: crate::store::MACHINE_PLANE1.to_owned(),
            stage: crate::store::Plane1State::Verifying.as_str().to_owned(),
            unit: format!("job:{}", job.job_id),
            started_ms,
            ended_ms: Some(ended_ms),
            wall_ms,
            cpu_user_ms,
            cpu_sys_ms: None,
            peak_rss_bytes,
            io_bytes: None,
            cache_hits,
            cache_misses: None,
            work_units_json,
            replay_token: Some(replay_token),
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

impl Drop for Engine {
    fn drop(&mut self) {
        self.events.close();
    }
}

#[cfg(test)]
mod tests;
