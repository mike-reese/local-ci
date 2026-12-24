use crate::config::{digest, hash_file, publish_evidence, root_owned, safe_rel_path, Repo};
use crate::receipt::{lower_hex, Identity};
use crate::runner::{steps, Request};
use anyhow::{ensure, Context, Result};
use rustix::fs::{open, openat2, Mode, OFlags, ResolveFlags};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const ABI: u32 = 2;
pub const NAME: &str = "ci.verdict.v1.json";
const VERIFIED: &str = "tmp/verified.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Verification {
    pub compiler: PathBuf,
    pub binary: String,
    pub stages: Vec<String>,
}

impl Verification {
    pub fn validate(&self) -> Result<()> {
        safe_rel_path(&self.binary)?;
        ensure!(
            self.compiler.starts_with("/usr")
                && self
                    .compiler
                    .components()
                    .all(|part| !matches!(part, std::path::Component::ParentDir))
                && !self.stages.is_empty()
                && self.stages.iter().all(|name| !name.trim().is_empty())
                && self.stages.iter().collect::<BTreeSet<_>>().len() == self.stages.len(),
            "invalid verification policy"
        );
        Ok(())
    }

    pub fn compiler_hash(&self, production: bool) -> Result<String> {
        self.validate()?;
        ensure!(
            self.compiler.canonicalize()? == self.compiler,
            "compiler must be a canonical executable"
        );
        if production {
            for parent in self.compiler.ancestors().skip(1) {
                root_owned(parent, true)?;
            }
            root_owned(&self.compiler, false)?;
        }
        let meta = self.compiler.symlink_metadata()?;
        ensure!(
            meta.is_file() && meta.mode() & 0o111 != 0,
            "invalid compiler"
        );
        hash_file(&self.compiler)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub verification: Verification,
    pub plan_sha256: String,
    pub compiler_sha256: String,
}

impl Plan {
    pub fn for_job(repo: &Repo, id: &Identity) -> Result<Option<Self>> {
        let Some(policy) = &repo.verification else {
            return Ok(None);
        };
        Ok(Some(Self {
            verification: policy.clone(),
            plan_sha256: digest(&serde_json::to_vec(&(steps(repo, id), &policy.stages))?),
            compiler_sha256: policy.compiler_hash(false)?,
        }))
    }

    pub fn environment(&self, command: &mut Command, req: &Request, out: &Path) {
        let id = &req.identity;
        command
            .env("LOCAL_CI_VERDICT_PATH", out.join(NAME))
            .env("LOCAL_CI_JOB_ID", req.job_id.to_string())
            .env("LOCAL_CI_ATTEMPT", id.attempt.to_string())
            .env("LOCAL_CI_BUILD_TREE", &id.revision.tree)
            .env(
                "LOCAL_CI_VERIFICATION_POLICY_SHA256",
                &id.revision.policy_sha256,
            )
            .env("LOCAL_CI_PLAN_SHA256", &self.plan_sha256)
            .env("LOCAL_CI_COMPILER_PATH", &self.verification.compiler)
            .env("LOCAL_CI_COMPILER_SHA256", &self.compiler_sha256);
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Passed,
    Rejected,
    Stalled,
    InfraError,
}

impl Outcome {
    pub fn into_result(self) -> Result<()> {
        match self {
            Self::Passed => Ok(()),
            failure => Err(failure.into()),
        }
    }

    pub fn exit(self) -> u8 {
        match self {
            Self::Passed => 0,
            Self::Rejected => 1,
            Self::Stalled => 66,
            Self::InfraError => 2,
        }
    }
}

impl std::fmt::Display for Outcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "verification {:?}", self)
    }
}
impl std::error::Error for Outcome {}

fn nullable<'de, T: Deserialize<'de>, D: Deserializer<'de>>(d: D) -> Result<Option<T>, D::Error> {
    Option::deserialize(d)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stage {
    name: String,
    verdict: Outcome,
    duration_ms: u64,
    #[serde(deserialize_with = "nullable")]
    cpu_ms: Option<u64>,
    #[serde(deserialize_with = "nullable")]
    peak_rss_bytes: Option<u64>,
    #[serde(deserialize_with = "nullable")]
    cache_hits: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkUnits {
    #[serde(deserialize_with = "nullable")]
    sql_queries: Option<u64>,
    #[serde(deserialize_with = "nullable")]
    migration_steps: Option<u64>,
    #[serde(deserialize_with = "nullable")]
    max_cone_depth: Option<u64>,
    #[serde(deserialize_with = "nullable")]
    max_reachable_tests: Option<u64>,
    #[serde(deserialize_with = "nullable")]
    test_only_count: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cleanup {
    dangling_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    schema: String,
    pub job_id: u64,
    attempt: u32,
    sha: String,
    tree: String,
    verification_policy_sha256: String,
    compiler_sha256: String,
    plan_sha256: String,
    #[serde(deserialize_with = "nullable")]
    pub binary_sha256: Option<String>,
    pub verdict: Outcome,
    duration_ms: u64,
    stages: Vec<Stage>,
    work_units: WorkUnits,
    #[serde(deserialize_with = "nullable")]
    cli_replay_token: Option<String>,
    #[serde(deserialize_with = "nullable")]
    verify_replay_token: Option<String>,
    cleanup: Cleanup,
}

impl Envelope {
    pub fn validate(&self, job: u64, id: &Identity, plan: &Plan) -> Result<()> {
        let r = &id.revision;
        ensure!(
            self.schema == "ci.verdict.v1"
                && job > 0
                && self.job_id == job
                && self.attempt > 0
                && self.attempt == id.attempt
                && self.sha == r.sha
                && self.tree == r.tree
                && lower_hex(&self.sha, 40)
                && lower_hex(&self.tree, 40)
                && self.verification_policy_sha256 == r.policy_sha256
                && self.compiler_sha256 == plan.compiler_sha256
                && self.plan_sha256 == plan.plan_sha256
                && [
                    &self.verification_policy_sha256,
                    &self.compiler_sha256,
                    &self.plan_sha256
                ]
                .iter()
                .all(|v| lower_hex(v, 64))
                && self.binary_sha256.as_ref().is_none_or(|v| lower_hex(v, 64)),
            "verdict identity mismatch"
        );
        plan.verification.validate()?;
        let expected = &plan.verification.stages;
        ensure!(
            self.stages.len() <= expected.len(),
            "unexpected verification stages"
        );
        for (index, stage) in self.stages.iter().enumerate() {
            ensure!(
                stage.name == expected[index]
                    && stage.duration_ms <= self.duration_ms
                    && (stage.verdict == Outcome::Passed
                        || (index + 1 == self.stages.len() && stage.verdict == self.verdict)),
                "invalid verification stage at position {index}"
            );
        }
        match self.verdict {
            Outcome::Passed => ensure!(
                self.binary_sha256.is_some()
                    && self.stages.len() == expected.len()
                    && self.cleanup.dangling_paths.is_empty(),
                "incomplete verification or cleanup"
            ),
            Outcome::Rejected => ensure!(
                self.stages.is_empty()
                    || self
                        .stages
                        .last()
                        .is_some_and(|s| s.verdict == Outcome::Rejected),
                "missing rejection"
            ),
            Outcome::Stalled | Outcome::InfraError => {}
        }
        ensure!(
            [&self.cli_replay_token, &self.verify_replay_token]
                .iter()
                .all(|channel| channel
                    .as_ref()
                    .is_none_or(|token| !token.trim().is_empty())),
            "empty replay token"
        );
        Ok(())
    }

    pub fn reconcile(&self, exit: Option<i32>) -> Result<()> {
        ensure!(
            exit == Some(i32::from(self.verdict.exit())),
            "verdict and process exit disagree"
        );
        Ok(())
    }

    pub fn plane1_stage_summary_json(&self, finished_ms: u64) -> Result<String> {
        let mut cursor = finished_ms.saturating_sub(self.duration_ms);
        let stages: Vec<serde_json::Value> = self
            .stages
            .iter()
            .map(|stage| {
                let started_ms = cursor;
                let ended_ms = started_ms.saturating_add(stage.duration_ms);
                cursor = ended_ms;
                serde_json::json!({
                    "stage_id": stage.name,
                    "verdict": stage.verdict,
                    "started_ms": started_ms,
                    "ended_ms": ended_ms,
                    "wall_ms": stage.duration_ms,
                    "duration_ms": stage.duration_ms,
                    "cpu_user_ms": stage.cpu_ms,
                    "peak_rss_bytes": stage.peak_rss_bytes,
                    "cache_hits": stage.cache_hits,
                })
            })
            .collect();
        Ok(serde_json::to_string(&stages)?)
    }

    pub fn work_units_json(&self) -> Result<String> {
        Ok(serde_json::to_string(&self.work_units)?)
    }

    pub fn blob_sha256(&self) -> Result<String> {
        Ok(digest(&serde_json::to_vec(self)?))
    }

    pub fn resource_totals(&self) -> (Option<u64>, Option<u64>, Option<u64>) {
        let mut cpu_sum: Option<u64> = None;
        let mut max_rss: Option<u64> = None;
        let mut cache_hits_sum: Option<u64> = None;
        for stage in &self.stages {
            if let Some(cpu) = stage.cpu_ms {
                cpu_sum = Some(cpu_sum.unwrap_or(0).saturating_add(cpu));
            }
            if let Some(rss) = stage.peak_rss_bytes {
                max_rss = Some(max_rss.map_or(rss, |cur| cur.max(rss)));
            }
            if let Some(hits) = stage.cache_hits {
                cache_hits_sum = Some(cache_hits_sum.unwrap_or(0).saturating_add(hits));
            }
        }
        (cpu_sum, max_rss, cache_hits_sum)
    }

    pub fn replay_token(&self) -> Option<&str> {
        self.verify_replay_token
            .as_deref()
            .or(self.cli_replay_token.as_deref())
    }
}

fn checked_file(dir: &Path, relative: &Path, owner: u32) -> Result<File> {
    let parent = open(
        dir,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let file = File::from(
        openat2(
            &parent,
            relative,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
        )
        .with_context(|| format!("opening {}", relative.display()))?,
    );
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.uid() == owner && meta.nlink() == 1,
        "untrusted verification file"
    );
    Ok(file)
}

pub fn read(dir: &Path, name: &Path, owner: u32) -> Result<Envelope> {
    // Leave room for the job, signature and artifact metadata in a lookup frame.
    const LIMIT: u64 = crate::ipc::FRAME_BYTES / 2;
    let file = checked_file(dir, name, owner)?;
    let mut bytes = vec![];
    file.take(LIMIT + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= LIMIT,
        "oversized verification envelope"
    );
    serde_json::from_slice(&bytes).context("invalid ci.verdict.v1")
}

pub fn record_exit(dir: &Path, req: &Request, exit: Option<i32>) -> Result<()> {
    if let Some(plan) = &req.verification {
        let report = read(
            dir,
            &Path::new("out").join(NAME),
            rustix::process::geteuid().as_raw(),
        )?;
        report.validate(req.job_id, &req.identity, plan)?;
        report.reconcile(exit)?;
        publish_evidence(&dir.join(VERIFIED), &serde_json::to_vec(&report)?)?;
        report.verdict.into_result()?;
    }
    Ok(())
}

pub fn verified(dir: &Path, job: u64, id: &Identity, plan: &Plan, owner: u32) -> Result<Envelope> {
    let report = read(dir, Path::new(VERIFIED), owner)?;
    report.validate(job, id, plan)?;
    check_binary(&dir.join("src"), &report, plan, owner)?;
    Ok(report)
}

pub fn check_binary(src: &Path, report: &Envelope, plan: &Plan, owner: u32) -> Result<()> {
    if report.verdict == Outcome::Passed {
        let mut file = checked_file(src, Path::new(&plan.verification.binary), owner)?;
        ensure!(file.metadata()?.len() > 0, "empty verified binary");
        let mut hash = Sha256::new();
        io::copy(&mut file, &mut hash)?;
        ensure!(
            report.binary_sha256 == Some(hex::encode(hash.finalize())),
            "verified binary changed"
        );
    }
    Ok(())
}
