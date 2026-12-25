use super::*;
use std::sync::mpsc::{sync_channel, RecvTimeoutError};
use std::time::Duration;

#[derive(Clone, Debug, Serialize, Deserialize, clap::Args)]
#[serde(deny_unknown_fields)]
#[group(skip)]
pub struct Prepare {
    #[arg(long, default_value = ".")]
    pub repo: String,
    #[arg(long)]
    pub candidate: String,
    #[arg(long)]
    pub base: String,
    #[arg(long = "ref")]
    pub candidate_ref: String,
    /// Replay the same job, including a terminal result, after a lost acknowledgement
    #[arg(long)]
    pub request_key: Option<String>,
    /// Queue this candidate behind required work
    #[serde(default)]
    #[arg(long, requires = "request_key")]
    pub speculative: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, clap::Args)]
#[serde(deny_unknown_fields)]
pub struct Attempt {
    #[arg(long, default_value = ".")]
    pub repo: String,
    #[arg(long)]
    pub job_id: u64,
    #[arg(long)]
    pub request_key: Option<String>,
    #[arg(long)]
    pub candidate: Option<String>,
    #[arg(long)]
    pub base: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Disposition {
    Candidate,
    Rejected,
    Stalled,
    Stopping,
    Invalidating,
    Cancelled,
    Promoted,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Preparation {
    request_key: Option<String>,
    candidate_ref: String,
    pub(super) speculative: bool,
    prior_job: Option<u64>,
    prior: runner::PriorSeal,
    pub(super) disposition: Disposition,
}

impl Preparation {
    pub(super) fn new_candidate(
        candidate_ref: String,
        prior_job: Option<u64>,
        prior: runner::PriorSeal,
    ) -> Self {
        Self {
            request_key: None,
            candidate_ref,
            speculative: false,
            prior_job,
            prior,
            disposition: Disposition::Candidate,
        }
    }

    pub(super) fn check(&self, job: &Job) -> Result<()> {
        let id = &job.identity;
        let r = &id.revision;
        let valid_state = match self.disposition {
            Disposition::Candidate => true,
            Disposition::Promoted => job.state == State::Passed,
            Disposition::Stopping | Disposition::Invalidating => job.state == State::Running,
            Disposition::Cancelled => job.state == State::Superseded,
            Disposition::Rejected | Disposition::Stalled => job.state == State::Failed,
        };
        ensure!(
            valid_state
                && id.run_id == job.job_id
                && id.attempt == 1
                && r.scope == Scope::Landed
                && r.git_ref == MAIN
                && lower_hex(&r.tree, 40)
                && lower_hex(&r.policy_sha256, 64)
                && lower_hex(&r.sha, 40)
                && lower_hex(&r.prior_sha, 40)
                && r.sha != r.prior_sha
                && self.prior_job.is_none_or(|n| n > 0 && n < job.job_id)
                && (!self.prior.passed
                    || self.prior.job_id.is_some() && self.prior.job_id == self.prior_job),
            "inconsistent preparation"
        );
        Ok(())
    }

    pub(super) fn key(&self) -> Option<&str> {
        self.request_key.as_deref()
    }
}

impl Job {
    pub(super) fn candidate(&self) -> Option<&Preparation> {
        self.preparation
            .as_ref()
            .filter(|meta| meta.disposition != Disposition::Promoted)
    }

    pub(super) fn prior(&self, engine: &Engine) -> runner::PriorSeal {
        self.candidate()
            .map(|meta| meta.prior.clone())
            .unwrap_or_else(|| engine.prior_seal(&self.identity.revision))
    }

    pub(super) fn stopping(&self) -> bool {
        self.candidate().is_some_and(|p| {
            matches!(
                p.disposition,
                Disposition::Stopping | Disposition::Invalidating
            )
        })
    }

    pub(super) fn stopped(&mut self) {
        if self
            .candidate()
            .is_some_and(|p| p.disposition == Disposition::Invalidating)
        {
            self.state = State::Superseded;
            self.preparation.as_mut().unwrap().disposition = Disposition::Candidate;
            return;
        }
        self.state = State::Superseded;
        self.preparation.as_mut().unwrap().disposition = Disposition::Cancelled;
        self.reason = "preparation cancelled".into();
    }

    pub(super) fn invalidate(&mut self, reason: &str) {
        if self.state == State::Running {
            self.preparation.as_mut().unwrap().disposition = Disposition::Invalidating;
        } else {
            self.state = State::Superseded;
            self.preparation.as_mut().unwrap().disposition = Disposition::Candidate;
        }
        self.reason = reason.into();
    }

    pub(super) fn failure(&mut self, report: Option<&verdict::Envelope>) {
        if let Some(meta) = &mut self.preparation {
            meta.disposition = match report.map(|gate| gate.verdict) {
                Some(verdict::Outcome::Rejected) => Disposition::Rejected,
                Some(verdict::Outcome::Stalled) => Disposition::Stalled,
                _ => Disposition::Candidate,
            };
        }
    }

    pub(super) fn promote_disposition(&mut self) -> Result<()> {
        self.preparation
            .as_mut()
            .context("missing preparation")?
            .disposition = Disposition::Promoted;
        Ok(())
    }

    pub(super) fn binding(&self, data: &Path, verdict: Verdict) -> Result<Option<String>> {
        let Some(prep) = self.candidate() else {
            return Ok(None);
        };
        let mut sealed = Vec::new();
        let path = data
            .join("jobs")
            .join(self.job_id.to_string())
            .join("sealed");
        if verdict == Verdict::Passed && path.try_exists()? {
            for entry in walkdir::WalkDir::new(&path)
                .follow_root_links(false)
                .sort_by_file_name()
            {
                let entry = entry?;
                let metadata = entry.path().symlink_metadata()?;
                ensure!(
                    metadata.uid() == rustix::process::geteuid().as_raw()
                        && metadata.mode() & 0o222 == 0
                        && (metadata.is_dir() || metadata.is_file() && metadata.nlink() == 1),
                    "unsealed preparation"
                );
                let hash = metadata
                    .is_file()
                    .then(|| hash_file(entry.path()))
                    .transpose()?;
                sealed.push((
                    entry.path().strip_prefix(&path)?.to_owned(),
                    metadata.mode(),
                    hash,
                ));
            }
        }
        Ok(Some(digest(&serde_json::to_vec(&(
            &prep.request_key,
            &prep.candidate_ref,
            prep.speculative,
            prep.prior_job,
            &prep.prior,
            sealed,
        ))?)))
    }

    fn view(&self, cancelling: bool) -> Value {
        let r = &self.identity.revision;
        let detail = self.preparation.as_ref().map(|p| p.disposition);
        let (state, stage, outcome) = match (self.state, detail) {
            (State::Queued, _) => ("active", "queued", None),
            (State::Running, Some(Disposition::Stopping)) => {
                ("invalidated", "stopping", Some("cancelled"))
            }
            (State::Running, Some(Disposition::Invalidating)) => {
                ("invalidated", "stopping", Some("invalidated"))
            }
            (State::Running, _) => ("active", "running", None),
            (State::Passed, _) => ("passed", "passed", Some("passed")),
            (State::Failed, Some(Disposition::Rejected)) => {
                ("rejected", "failed", Some("rejected"))
            }
            (State::Failed, Some(Disposition::Stalled)) => {
                ("infrastructure", "failed", Some("stalled"))
            }
            (State::Failed, _) => ("infrastructure", "failed", Some("infrastructure")),
            (State::Superseded, Some(Disposition::Cancelled)) => {
                ("invalidated", "cancelled", Some("cancelled"))
            }
            (State::Superseded, _) => ("invalidated", "superseded", Some("invalidated")),
        };
        let meta = self.preparation.as_ref();
        let ok = if cancelling {
            stage == "cancelled"
        } else {
            matches!(state, "passed" | "active")
        };
        json!({
            "version":1, "ok":ok, "state":state, "stage":stage, "outcome":outcome, "reason":self.reason,
            "job_id":self.job_id, "run_id":self.identity.run_id, "attempt":self.identity.attempt,
            "repo":r.repo, "scope":r.scope, "git_ref":r.git_ref, "candidate":r.sha, "sha":r.sha,
            "base":r.prior_sha, "prior_sha":r.prior_sha, "tree":r.tree, "policy_sha256":r.policy_sha256,
            "request_key":meta.and_then(Preparation::key),
            "speculative":meta.is_some_and(|m|m.speculative),
            "diff_base":meta.filter(|m|m.prior.passed).map(|_|&r.prior_sha),
            "promoted":detail==Some(Disposition::Promoted),
        })
    }
}

impl Ledger {
    fn prior_job(&self, repo: &str) -> Option<&Job> {
        self.jobs.iter().rev().find(|job| {
            !job.is_prepare_candidate()
                && job.identity.revision.scope == Scope::Landed
                && job.identity.revision.repo == repo
        })
    }

    fn exact(&self, repo: &str, id: u64) -> Result<&Job> {
        id.checked_sub(1)
            .and_then(|i| self.jobs.get(i as usize))
            .filter(|j| j.identity.revision.repo == repo && j.job_id == id)
            .context("no such job for repository")
    }

    fn latest_candidate(&self, repo: &str, sha: &str, base: &str) -> Option<&Job> {
        self.jobs.iter().rev().find(|job| {
            let r = &job.identity.revision;
            job.candidate().is_some() && r.repo == repo && r.sha == sha && r.prior_sha == base
        })
    }
}

impl Engine {
    pub(super) fn prepared_landing(&self, revision: &Revision) -> Result<Option<(u64, Receipt)>> {
        let job = self
            .ledger
            .lock()
            .unwrap()
            .latest_candidate(&revision.repo, &revision.sha, &revision.prior_sha)
            .cloned();
        let Some(job) =
            job.filter(|j| j.state == State::Passed && &j.identity.revision == revision)
        else {
            return Ok(None);
        };
        let Ok(proof) = self.read_receipt(&job) else {
            return Ok(None);
        };
        if proof.payload.verdict != Verdict::Passed {
            return Ok(None);
        }
        let binding = job
            .binding(&self.data, Verdict::Passed)?
            .context("missing preparation binding")?;
        let artifacts = self
            .registry
            .repo(&revision.repo)?
            .requires_sealed_artifacts(revision.scope);
        if !self.job_current(&job)? {
            return Ok(None);
        }
        let signed = proof.promote(&self.key, &job.identity, artifacts, &binding)?;
        Ok(Some((job.job_id, signed)))
    }

    pub fn prepare(&self, request: Prepare) -> Result<Value> {
        let source = self.registry.repo(&request.repo)?;
        let _guard = self.admission[&request.repo].lock().unwrap();
        let Prepare {
            repo,
            candidate,
            base,
            candidate_ref,
            request_key,
            speculative,
        } = request;
        ensure!(
            lower_hex(&candidate, 40) && lower_hex(&base, 40) && candidate != base,
            "expected distinct full candidate and base commits"
        );
        ensure!(
            !speculative || request_key.is_some(),
            "speculation requires a request key"
        );
        if let Some(key) = &request_key {
            ensure!(
                !key.is_empty()
                    && key.len() <= 256
                    && !key.chars().any(|c| c.is_control() || c.is_whitespace()),
                "invalid request key"
            );
            let existing = self
                .ledger
                .lock()
                .unwrap()
                .jobs
                .iter()
                .find(|job| {
                    job.identity.revision.repo == repo
                        && job
                            .preparation
                            .as_ref()
                            .is_some_and(|meta| meta.request_key == request_key)
                })
                .cloned();
            if let Some(job) = existing {
                let meta = job.preparation.as_ref().unwrap();
                ensure!(
                    job.identity.revision.sha == candidate
                        && job.identity.revision.prior_sha == base
                        && meta.speculative == speculative
                        && meta.candidate_ref == candidate_ref,
                    "request key belongs to another preparation"
                );
                return Ok(self.inspect_candidate(job)?.view(false));
            }
        }
        let prior_job = {
            let ledger = self.ledger.lock().unwrap();
            let prior = ledger.prior_job(&repo);
            ensure!(
                prior.is_none_or(|p| p.identity.revision.sha == base),
                "base differs from the last landing"
            );
            prior.map(|p| p.job_id)
        };
        let mirror = vcs::mirror_path(&self.data, &repo);
        ensure!(
            vcs::mirror(&mirror, source, self.owner)? == base,
            "stale preparation base"
        );
        let tree = vcs::fetch_candidate(
            &mirror,
            source,
            self.owner,
            &candidate_ref,
            &candidate,
            &base,
        )?;
        let policy_sha256 = self.policy_at(&repo, &candidate)?;
        let revision = Revision {
            repo,
            scope: Scope::Landed,
            git_ref: MAIN.into(),
            sha: candidate,
            tree,
            prior_sha: base,
            policy_sha256,
        };
        ensure!(
            self.valid(&revision, false)?
                && vcs::source_tip(source, MAIN, self.owner)? == revision.prior_sha,
            "source or policy changed during preparation"
        );
        let prior = self.prior_seal(&revision);
        let prep = Preparation {
            candidate_ref,
            request_key,
            speculative,
            prior_job,
            prior,
            disposition: Disposition::Candidate,
        };
        let existing = self
            .ledger
            .lock()
            .unwrap()
            .latest_candidate(&revision.repo, &revision.sha, &revision.prior_sha)
            .cloned();
        if let Some(job) = existing.filter(|j| j.state.active() || j.state == State::Passed) {
            let current = self.inspect_candidate(job)?;
            if current.state != State::Superseded {
                let meta = current.candidate().unwrap();
                ensure!(
                    meta.request_key == prep.request_key
                        && meta.candidate_ref == prep.candidate_ref
                        && meta.speculative == prep.speculative,
                    "candidate already has a different request"
                );
                return Ok(current.view(false));
            }
        }
        let job = self.mutate(|ledger| ledger.enqueue(&self.data, revision, None, Some(prep)))?;
        self.wake_queue(&job);
        Ok(job.view(false))
    }

    pub(super) fn wake_queue(&self, admitted: &Job) {
        if admitted.state == State::Queued && !admitted.candidate().is_some_and(|m| m.speculative) {
            let running = self
                .ledger
                .lock()
                .unwrap()
                .jobs
                .iter()
                .find(|other| {
                    other.identity.revision.repo == admitted.identity.revision.repo
                        && other.state == State::Running
                        && other.candidate().is_some()
                        && !other.stopping()
                })
                .cloned();
            if let Some(job) = running {
                if let Err(error) = self.inspect_candidate(job) {
                    eprintln!("cannot recheck running preparation: {error:#}");
                }
            }
        }
        self.ready.notify_all();
    }

    fn stop_requested(&self, job: &Job) -> Result<bool> {
        let state = self.ledger.lock().unwrap();
        let current = state.exact(&job.identity.revision.repo, job.job_id)?;
        ensure!(
            current.state == State::Running
                && current.identity == job.identity
                && current.candidate().is_some()
                && job.candidate().is_some(),
            "preparation changed while running"
        );
        Ok(current.stopping())
    }

    fn verify_staged_preparation(&self, job: &Job) -> Result<()> {
        let dir = self.data.join("jobs").join(job.job_id.to_string());
        let path = dir.join("request.json");
        let parent = dir.symlink_metadata()?;
        let file = path.symlink_metadata()?;
        let owner = rustix::process::geteuid().as_raw();
        ensure!(
            parent.is_dir()
                && parent.uid() == owner
                && parent.mode() & 0o022 == 0
                && file.is_file()
                && file.uid() == owner
                && file.mode() & 0o777 == 0o444
                && file.nlink() == 1,
            "untrusted worker request"
        );
        let staged: runner::Request = read_json(&path)?;
        ensure!(
            staged.preparing
                && staged.job_id == job.job_id
                && staged.identity == job.identity
                && staged.prior == job.prior(self),
            "worker request does not match running preparation"
        );
        Ok(())
    }

    pub(super) fn quiesce_interrupted(
        &self,
        job: &Job,
        stop: impl FnOnce(u64) -> Result<()>,
        require_idle: impl FnOnce(u64) -> Result<()>,
    ) -> Result<()> {
        if job.candidate().is_some() {
            if let Err(error) = self.verify_staged_preparation(job) {
                // A crash before staging can leave a claim without a request.
                return require_idle(job.job_id).with_context(|| {
                    format!(
                        "cannot safely recover preparation {}: {error:#}",
                        job.job_id
                    )
                });
            }
        }
        stop(job.job_id).context("cannot stop interrupted CI job")
    }

    pub(super) fn supervise_preparation(
        &self,
        job: &Job,
        start: impl FnOnce(u64) -> Result<()> + Send,
        stop: impl Fn(u64) -> Result<()>,
    ) -> Result<()> {
        ensure!(
            !self.stop_requested(job)?,
            "preparation stopped before launch"
        );
        self.verify_staged_preparation(job)?;
        // Only the scheduler that launched this exact attempt can stop it. Even
        // an error must join start --wait before releasing the lease or scratch.
        std::thread::scope(|scope| {
            let (send, exit) = sync_channel(1);
            let id = job.job_id;
            scope.spawn(move || {
                let _ = send.send(start(id));
            });
            let mut delay = Duration::from_millis(100);
            loop {
                match exit.recv_timeout(delay) {
                    Ok(result) => return result,
                    Err(RecvTimeoutError::Disconnected) => anyhow::bail!("worker waiter exited"),
                    Err(RecvTimeoutError::Timeout) => {}
                }
                if self.stop_requested(job)? {
                    if let Err(error) = self.verify_staged_preparation(job) {
                        eprintln!(
                            "waiting for preparation {id} to exit without a signal: {error:#}"
                        );
                        return Err(error);
                    }
                    if let Ok(result) = exit.try_recv() {
                        return result;
                    }
                    if let Err(error) = stop(id) {
                        eprintln!("could not stop preparation {id}: {error:#}");
                    }
                    // A stop can beat unit activation. Only the launcher returning
                    // proves completion, so retry a missed stop with bounded backoff.
                    delay = (delay * 2).min(Duration::from_secs(2));
                }
            }
        })
    }

    fn same_prior(&self, job: &Job) -> bool {
        let r = &job.identity.revision;
        let meta = job.candidate().unwrap();
        let prior_job = self
            .ledger
            .lock()
            .unwrap()
            .prior_job(&r.repo)
            .map(|j| j.job_id);
        prior_job == meta.prior_job && self.prior_seal(r) == meta.prior
    }

    pub(super) fn job_current(&self, job: &Job) -> Result<bool> {
        let r = &job.identity.revision;
        if !self.valid(r, false)? {
            return Ok(false);
        }
        let Some(meta) = job.candidate() else {
            return Ok(true);
        };
        let source = self.registry.repo(&r.repo)?;
        let main = vcs::source_tip(source, MAIN, self.owner)?;
        Ok(
            (main == r.prior_sha || job.state == State::Passed && main == r.sha)
                && vcs::source_tip(source, &meta.candidate_ref, self.owner)
                    .is_ok_and(|tip| tip == r.sha)
                && self.same_prior(job),
        )
    }

    fn inspect_candidate(&self, job: Job) -> Result<Job> {
        if job.candidate().is_none() && job.state == State::Passed {
            ensure!(
                self.read_receipt(&job)?.payload.verdict == Verdict::Passed,
                "missing passing evidence"
            );
        }
        let Some(meta) = job.candidate() else {
            return Ok(job);
        };
        if job.stopping() || job.state == State::Superseded {
            return Ok(job);
        }
        let expected = match meta.disposition {
            Disposition::Rejected => Some(verdict::Outcome::Rejected),
            Disposition::Stalled => Some(verdict::Outcome::Stalled),
            _ => None,
        };
        let invalid = !self.job_current(&job)?
            || match job.state {
                State::Passed => !self
                    .read_receipt(&job)
                    .is_ok_and(|proof| proof.payload.verdict == Verdict::Passed),
                State::Failed if expected.is_some() => {
                    !self.read_receipt(&job).is_ok_and(|proof| {
                        proof.payload.verdict == Verdict::Failed
                            && proof.payload.gate.map(|gate| gate.verdict) == expected
                    })
                }
                _ => false,
            };
        if invalid {
            return self.mutate(|ledger| {
                let current = &mut ledger.jobs[(job.job_id - 1) as usize];
                if !current.stopping() {
                    current.invalidate("preparation source, prior, policy or evidence changed");
                }
                Ok(current.clone())
            });
        }
        Ok(job)
    }

    pub fn prepare_status(&self, query: Attempt, cancel: bool) -> Result<Value> {
        self.registry.repo(&query.repo)?;
        let guard = self.admission[&query.repo].lock().unwrap();
        let job = self
            .ledger
            .lock()
            .unwrap()
            .exact(&query.repo, query.job_id)?
            .clone();
        let r = &job.identity.revision;
        let meta = job
            .preparation
            .as_ref()
            .context("job is not a preparation")?;
        ensure!(
            query.candidate.as_ref().is_none_or(|sha| sha == &r.sha)
                && query.base.as_ref().is_none_or(|base| base == &r.prior_sha)
                && (query.request_key.is_none() && !cancel
                    || meta.request_key == query.request_key),
            "preparation identity mismatch"
        );
        if !cancel {
            return Ok(self.inspect_candidate(job)?.view(false));
        }
        ensure!(job.candidate().is_some(), "already promoted");
        if !job.state.active() {
            return Ok(job.view(true));
        }
        let job = self.mutate(|ledger| {
            let current = &mut ledger.jobs[(query.job_id - 1) as usize];
            match current.state {
                State::Queued => current.stopped(),
                State::Running if !current.stopping() => {
                    current.preparation.as_mut().unwrap().disposition = Disposition::Stopping;
                    current.reason = "stopping preparation".into();
                }
                _ => {}
            }
            Ok(current.clone())
        })?;
        drop(guard);
        if job.stopping() && self.owner.is_some() {
            let (ledger, _) = self
                .ready
                .wait_timeout_while(self.ledger.lock().unwrap(), Duration::from_secs(5), |s| {
                    s.jobs[(job.job_id - 1) as usize].stopping()
                })
                .unwrap();
            return Ok(ledger.exact(&query.repo, job.job_id)?.view(true));
        }
        Ok(job.view(true))
    }

    pub fn job_view(&self, repo: &str, id: u64) -> Result<Value> {
        self.registry.repo(repo)?;
        let _guard = self.admission[repo].lock().unwrap();
        let job = self.ledger.lock().unwrap().exact(repo, id)?.clone();
        let job = self.inspect_candidate(job)?;
        let mut out = job.view(false);
        out["kind"] = json!(if job.candidate().is_some() {
            "prepare"
        } else {
            "normal"
        });
        out["unit"] = json!(runner::unit(job.job_id));
        if job.state.active() {
            if let Some(live) = crate::live::snapshot(&self.data, job.job_id) {
                out["live"] = json!(live);
            }
        }
        Ok(out)
    }
}
