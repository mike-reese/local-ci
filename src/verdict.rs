use crate::config::{
    digest, hash_file, publish_evidence, root_owned, safe_rel_path, trusted_owned, Repo, TrustMode,
};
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
        self.validate_for(TrustMode::current() == TrustMode::Root)
    }

    pub fn validate_for(&self, production: bool) -> Result<()> {
        safe_rel_path(&self.binary)?;
        ensure!(
            self.compiler.is_absolute()
                && (!production || self.compiler.starts_with("/usr"))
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
        self.validate_for(production)?;
        ensure!(
            self.compiler.canonicalize()? == self.compiler,
            "compiler must be a canonical executable"
        );
        if production {
            for parent in self.compiler.ancestors().skip(1) {
                root_owned(parent, true)?;
            }
            root_owned(&self.compiler, false)?;
        } else {
            let expected_uid = rustix::process::geteuid().as_raw();
            let usr_safe_entry = |path: &Path, dir: bool| -> bool {
                let Ok(meta) = path.symlink_metadata() else {
                    return false;
                };
                let ok_kind = if dir { meta.is_dir() } else { meta.is_file() };
                // Inside bwrap --unshare-user, host uid 0 (/usr/*) maps to overflowuid 65534,
                // and synthetic rootfs "/" is owned by the unprivileged caller (expected_uid).
                let ok_uid =
                    meta.uid() == 0 || meta.uid() == 65534 || (dir && meta.uid() == expected_uid);
                ok_kind && ok_uid && meta.mode() & 0o022 == 0
            };
            let is_trusted_usr = self.compiler.starts_with("/usr")
                && usr_safe_entry(&self.compiler, false)
                && self
                    .compiler
                    .ancestors()
                    .skip(1)
                    .all(|parent| usr_safe_entry(parent, true));
            if !is_trusted_usr {
                trusted_owned(&self.compiler, false, expected_uid)?;
            }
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

    pub fn env_pairs(&self, req: &Request, out: &Path) -> Vec<(&'static str, std::ffi::OsString)> {
        let id = &req.identity;
        vec![
            ("LOCAL_CI_VERDICT_PATH", out.join(NAME).into_os_string()),
            ("LOCAL_CI_JOB_ID", req.job_id.to_string().into()),
            ("LOCAL_CI_ATTEMPT", id.attempt.to_string().into()),
            ("LOCAL_CI_BUILD_TREE", id.revision.tree.clone().into()),
            (
                "LOCAL_CI_VERIFICATION_POLICY_SHA256",
                id.revision.policy_sha256.clone().into(),
            ),
            ("LOCAL_CI_PLAN_SHA256", self.plan_sha256.clone().into()),
            (
                "LOCAL_CI_COMPILER_PATH",
                self.verification.compiler.as_os_str().to_owned(),
            ),
            (
                "LOCAL_CI_COMPILER_SHA256",
                self.compiler_sha256.clone().into(),
            ),
        ]
    }

    pub fn environment(&self, command: &mut Command, req: &Request, out: &Path) {
        for (key, value) in self.env_pairs(req, out) {
            command.env(key, value);
        }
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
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
            Outcome::Passed => {
                let targeted = self.mode.as_deref() == Some("targeted");
                let stages_ok = if targeted {
                    (self.stages.len() == expected.len() && self.binary_sha256.is_some())
                        || (!self.stages.is_empty()
                            && self.stages.last().is_some_and(|s| s.name == "test"))
                } else {
                    self.binary_sha256.is_some() && self.stages.len() == expected.len()
                };
                ensure!(
                    stages_ok && self.cleanup.dangling_paths.is_empty(),
                    "incomplete verification or cleanup"
                );
            }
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
            self.mode
                .as_deref()
                .is_none_or(|m| matches!(m, "targeted" | "full")),
            "invalid verification mode"
        );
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

    pub fn resolved_mode(&self, full_gate: bool) -> &'static str {
        match self.mode.as_deref() {
            Some("targeted") => "targeted",
            Some("full") => "full",
            _ if full_gate => "full",
            _ if self.work_units.max_reachable_tests.is_some()
                || self
                    .stages
                    .iter()
                    .any(|s| s.cache_hits.is_some_and(|h| h > 0)) =>
            {
                "targeted"
            }
            _ => "full",
        }
    }

    pub fn failing_stage_signatures(&self) -> Vec<String> {
        let mut sigs = Vec::new();
        for stage in &self.stages {
            if stage.verdict != Outcome::Passed {
                sigs.push(format!("stage:{}:{:?}", stage.name, stage.verdict));
            }
        }
        if sigs.is_empty() && self.verdict != Outcome::Passed {
            sigs.push(format!("verdict:{:?}", self.verdict));
        }
        sigs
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
        if report.mode.as_deref() == Some("targeted") && report.binary_sha256.is_none() {
            return Ok(());
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use tempfile::TempDir;

    fn make_verification(compiler: PathBuf) -> Verification {
        Verification {
            compiler,
            binary: "out/lifeos".into(),
            stages: vec!["check".into(), "test".into()],
        }
    }

    #[test]
    fn rootless_user_mode_accepts_caller_owned_canonical_compiler_and_usr_compiler() {
        let dir = TempDir::new().unwrap();
        let toolchain = dir.path().join("toolchains/v0.0.19");
        fs::create_dir_all(&toolchain).unwrap();
        let blood = toolchain.join("blood").canonicalize().unwrap_or_else(|_| {
            let p = toolchain.join("blood");
            fs::write(&p, b"#!/bin/sh\nexit 0\n").unwrap();
            p.canonicalize().unwrap()
        });
        fs::set_permissions(&blood, fs::Permissions::from_mode(0o755)).unwrap();

        let policy = make_verification(blood.clone());
        // TrustMode::User (production = false) accepts caller-owned canonical executable
        policy.validate_for(false).unwrap();
        let hash = policy.compiler_hash(false).unwrap();
        assert_eq!(hash.len(), 64);

        // TrustMode::Root (production = true) rejects compiler outside /usr
        assert!(policy.validate_for(true).is_err());
        assert!(policy.compiler_hash(true).is_err());

        // Root-owned /usr compiler also accepted in TrustMode::User
        let usr_bin = PathBuf::from("/usr/bin/true").canonicalize().unwrap();
        if usr_bin.starts_with("/usr") {
            let usr_policy = make_verification(usr_bin);
            usr_policy.validate_for(false).unwrap();
            usr_policy.validate_for(true).unwrap();
            assert_eq!(usr_policy.compiler_hash(false).unwrap().len(), 64);
        }
    }

    #[test]
    fn rootless_compiler_validation_rejects_relative_parent_nonexec_symlink_and_world_writable() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap();

        // 1. Relative compiler path
        let rel = make_verification(PathBuf::from("blood"));
        assert!(rel.validate_for(false).is_err());
        assert!(rel.compiler_hash(false).is_err());

        // 2. Parent traversal `..`
        let dotdot = make_verification(root.join("a/../blood"));
        assert!(dotdot.validate_for(false).is_err());
        assert!(dotdot.compiler_hash(false).is_err());

        // 3. Non-executable regular file
        let nonexec = root.join("nonexec-blood");
        fs::write(&nonexec, b"not executable").unwrap();
        fs::set_permissions(&nonexec, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(make_verification(nonexec).compiler_hash(false).is_err());

        // 4. World-writable executable
        let world_writable = root.join("ww-blood");
        fs::write(&world_writable, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&world_writable, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(make_verification(world_writable)
            .compiler_hash(false)
            .is_err());

        // 5. Group-writable executable
        let group_writable = root.join("gw-blood");
        fs::write(&group_writable, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&group_writable, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(make_verification(group_writable)
            .compiler_hash(false)
            .is_err());

        // 6. Symlink (non-canonical path)
        let real = root.join("real-blood");
        fs::write(&real, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).unwrap();
        let link = root.join("link-blood");
        symlink(&real, &link).unwrap();
        assert!(make_verification(link).compiler_hash(false).is_err());

        // 7. Empty/duplicate stages or unsafe binary path
        let dup_stages = Verification {
            compiler: real.clone(),
            binary: "out/lifeos".into(),
            stages: vec!["check".into(), "check".into()],
        };
        assert!(dup_stages.validate_for(false).is_err());

        let bad_binary = Verification {
            compiler: real,
            binary: "../escape".into(),
            stages: vec!["check".into()],
        };
        assert!(bad_binary.validate_for(false).is_err());
    }

    fn make_six_stage_plan_and_identity(compiler: PathBuf) -> (Identity, Plan) {
        use crate::receipt::{Revision, Scope};
        let policy = Verification {
            compiler,
            binary: "out/lifeos".into(),
            stages: vec![
                "version".into(),
                "check".into(),
                "lint".into(),
                "test".into(),
                "build".into(),
                "smoke".into(),
            ],
        };
        let compiler_sha256 = policy.compiler_hash(false).unwrap();
        let plan_sha256 = "1".repeat(64);
        let id = Identity {
            revision: Revision {
                repo: "choose-greatness".into(),
                scope: Scope::Landed,
                git_ref: "refs/heads/main".into(),
                sha: "a".repeat(40),
                tree: "b".repeat(40),
                prior_sha: "c".repeat(40),
                policy_sha256: "2".repeat(64),
            },
            run_id: 1,
            attempt: 1,
        };
        let plan = Plan {
            verification: policy,
            plan_sha256,
            compiler_sha256,
        };
        (id, plan)
    }

    fn make_stage(name: &str, verdict: Outcome) -> Stage {
        Stage {
            name: name.into(),
            verdict,
            duration_ms: 10,
            cpu_ms: Some(5),
            peak_rss_bytes: Some(4096),
            cache_hits: Some(1),
        }
    }

    fn make_envelope(
        id: &Identity,
        plan: &Plan,
        mode: Option<&str>,
        binary_sha256: Option<String>,
        stage_names: &[&str],
        dangling_paths: Vec<String>,
    ) -> Envelope {
        Envelope {
            schema: "ci.verdict.v1".into(),
            job_id: 7,
            attempt: id.attempt,
            sha: id.revision.sha.clone(),
            tree: id.revision.tree.clone(),
            verification_policy_sha256: id.revision.policy_sha256.clone(),
            compiler_sha256: plan.compiler_sha256.clone(),
            plan_sha256: plan.plan_sha256.clone(),
            binary_sha256,
            verdict: Outcome::Passed,
            mode: mode.map(str::to_owned),
            duration_ms: 100,
            stages: stage_names
                .iter()
                .map(|name| make_stage(name, Outcome::Passed))
                .collect(),
            work_units: WorkUnits {
                sql_queries: None,
                migration_steps: None,
                max_cone_depth: Some(2),
                max_reachable_tests: Some(4),
                test_only_count: Some(0),
            },
            cli_replay_token: Some("tok_cli".into()),
            verify_replay_token: Some("tok_verify".into()),
            cleanup: Cleanup { dangling_paths },
        }
    }

    #[test]
    fn targeted_mode_accepts_test_prefix_without_binary_and_skips_binary_check() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let compiler = root.join("blood");
        fs::write(&compiler, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&compiler, fs::Permissions::from_mode(0o755)).unwrap();

        let (id, plan) = make_six_stage_plan_and_identity(compiler);
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        let owner = rustix::process::geteuid().as_raw();

        // (a) mode: Some("targeted") with 4 stages ending at "test" and binary_sha256: None passes
        let env = make_envelope(
            &id,
            &plan,
            Some("targeted"),
            None,
            &["version", "check", "lint", "test"],
            vec![],
        );
        env.validate(7, &id, &plan).unwrap();
        // out/lifeos does not exist, yet check_binary succeeds because targeted + binary_sha256: None
        check_binary(&src, &env, &plan, owner).unwrap();

        // If targeted mode DOES provide binary_sha256, check_binary STILL verifies the binary hash!
        let env_with_hash = make_envelope(
            &id,
            &plan,
            Some("targeted"),
            Some("f".repeat(64)),
            &["version", "check", "lint", "test"],
            vec![],
        );
        env_with_hash.validate(7, &id, &plan).unwrap();
        assert!(check_binary(&src, &env_with_hash, &plan, owner).is_err());

        let bin_path = src.join("out/lifeos");
        fs::create_dir_all(bin_path.parent().unwrap()).unwrap();
        fs::write(&bin_path, b"elf-payload").unwrap();
        let actual_hash = hash_file(&bin_path).unwrap();
        let env_with_real_hash = make_envelope(
            &id,
            &plan,
            Some("targeted"),
            Some(actual_hash),
            &["version", "check", "lint", "test"],
            vec![],
        );
        check_binary(&src, &env_with_real_hash, &plan, owner).unwrap();
    }

    #[test]
    fn targeted_mode_rejects_missing_test_wrong_order_or_dangling_paths() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let compiler = root.join("blood");
        fs::write(&compiler, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&compiler, fs::Permissions::from_mode(0o755)).unwrap();

        let (id, plan) = make_six_stage_plan_and_identity(compiler);

        // Missing "test" stage (stops at "lint")
        let missing_test = make_envelope(
            &id,
            &plan,
            Some("targeted"),
            None,
            &["version", "check", "lint"],
            vec![],
        );
        assert!(missing_test.validate(7, &id, &plan).is_err());

        // Empty stages
        let empty_stages = make_envelope(&id, &plan, Some("targeted"), None, &[], vec![]);
        assert!(empty_stages.validate(7, &id, &plan).is_err());

        // Wrong stage order ("lint" before "check")
        let wrong_order = make_envelope(
            &id,
            &plan,
            Some("targeted"),
            None,
            &["version", "lint", "check", "test"],
            vec![],
        );
        assert!(wrong_order.validate(7, &id, &plan).is_err());

        // Non-empty dangling_paths
        let dangling = make_envelope(
            &id,
            &plan,
            Some("targeted"),
            None,
            &["version", "check", "lint", "test"],
            vec!["tmp/leak".into()],
        );
        assert!(dangling.validate(7, &id, &plan).is_err());

        // Partial prefix past "test" (ends at "build", not "test" and not full)
        let stops_at_build = make_envelope(
            &id,
            &plan,
            Some("targeted"),
            None,
            &["version", "check", "lint", "test", "build"],
            vec![],
        );
        assert!(stops_at_build.validate(7, &id, &plan).is_err());
    }

    #[test]
    fn full_and_none_modes_still_reject_partial_stages_or_missing_binary_hash() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let compiler = root.join("blood");
        fs::write(&compiler, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&compiler, fs::Permissions::from_mode(0o755)).unwrap();

        let (id, plan) = make_six_stage_plan_and_identity(compiler);
        let full_stages = ["version", "check", "lint", "test", "build", "smoke"];
        let partial_stages = ["version", "check", "lint", "test"];
        let dummy_hash = Some("e".repeat(64));

        for mode in [Some("full"), None] {
            // 4 stages with binary_sha256: None -> REJECTED
            let p_none = make_envelope(&id, &plan, mode, None, &partial_stages, vec![]);
            assert!(p_none.validate(7, &id, &plan).is_err());

            // 4 stages even WITH binary_sha256: Some(...) -> REJECTED
            let p_hash = make_envelope(
                &id,
                &plan,
                mode,
                dummy_hash.clone(),
                &partial_stages,
                vec![],
            );
            assert!(p_hash.validate(7, &id, &plan).is_err());

            // All 6 stages with binary_sha256: None -> REJECTED
            let f_none = make_envelope(&id, &plan, mode, None, &full_stages, vec![]);
            assert!(f_none.validate(7, &id, &plan).is_err());

            // All 6 stages with binary_sha256: Some(...) -> ACCEPTED
            let f_ok = make_envelope(&id, &plan, mode, dummy_hash.clone(), &full_stages, vec![]);
            f_ok.validate(7, &id, &plan).unwrap();
        }
    }
}
