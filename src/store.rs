use crate::config::{atomic, digest, now_ms};
use anyhow::{bail, ensure, Context, Result};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

pub const CONTRACT_SCHEMA_VERSION: u32 = 1;
pub const MACHINE_PLANE1: &str = "ci.plane1_landing";
pub const MACHINE_PLANE2: &str = "ci.plane2_release";
pub const MACHINE_LEASE: &str = "ci.worktree_lease";
pub const RING_30D_MS: u64 = 30 * 24 * 60 * 60 * 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Plane1State {
    Queued,
    Integrating,
    Verifying,
    Publishing,
    Landed,
    Quarantined,
    Superseded,
    Cancelled,
    Escalated,
}

impl Plane1State {
    pub const ALL: &'static [Self] = &[
        Self::Queued,
        Self::Integrating,
        Self::Verifying,
        Self::Publishing,
        Self::Landed,
        Self::Quarantined,
        Self::Superseded,
        Self::Cancelled,
        Self::Escalated,
    ];

    pub const TRANSITIONS: &'static [(Self, Self)] = &[
        (Self::Queued, Self::Integrating),
        (Self::Queued, Self::Superseded),
        (Self::Queued, Self::Cancelled),
        (Self::Queued, Self::Quarantined),
        (Self::Queued, Self::Escalated),
        (Self::Integrating, Self::Verifying),
        (Self::Integrating, Self::Quarantined),
        (Self::Integrating, Self::Superseded),
        (Self::Integrating, Self::Cancelled),
        (Self::Integrating, Self::Escalated),
        (Self::Verifying, Self::Publishing),
        (Self::Verifying, Self::Quarantined),
        (Self::Verifying, Self::Superseded),
        (Self::Verifying, Self::Cancelled),
        (Self::Verifying, Self::Escalated),
        (Self::Publishing, Self::Landed),
        (Self::Publishing, Self::Quarantined),
        (Self::Publishing, Self::Cancelled),
        (Self::Publishing, Self::Escalated),
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Integrating => "integrating",
            Self::Verifying => "verifying",
            Self::Publishing => "publishing",
            Self::Landed => "landed",
            Self::Quarantined => "quarantined",
            Self::Superseded => "superseded",
            Self::Cancelled => "cancelled",
            Self::Escalated => "escalated",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "queued" => Ok(Self::Queued),
            "integrating" => Ok(Self::Integrating),
            "verifying" => Ok(Self::Verifying),
            "publishing" => Ok(Self::Publishing),
            "landed" => Ok(Self::Landed),
            "quarantined" => Ok(Self::Quarantined),
            "superseded" => Ok(Self::Superseded),
            "cancelled" => Ok(Self::Cancelled),
            "escalated" => Ok(Self::Escalated),
            other => bail!("unknown Plane1State: {other}"),
        }
    }

    pub const fn is_active(self) -> bool {
        matches!(
            self,
            Self::Queued | Self::Integrating | Self::Verifying | Self::Publishing
        )
    }

    pub const fn is_terminal(self) -> bool {
        !self.is_active()
    }

    pub fn can_transition_to(self, next: Self) -> bool {
        Self::TRANSITIONS.contains(&(self, next))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Plane2State {
    Coalescing,
    Building,
    Rehearsing,
    Diffing,
    CuttingOver,
    Live,
    Failed,
    Reverted,
    Superseded,
}

impl Plane2State {
    pub const ALL: &'static [Self] = &[
        Self::Coalescing,
        Self::Building,
        Self::Rehearsing,
        Self::Diffing,
        Self::CuttingOver,
        Self::Live,
        Self::Failed,
        Self::Reverted,
        Self::Superseded,
    ];

    pub const TRANSITIONS: &'static [(Self, Self)] = &[
        (Self::Coalescing, Self::Building),
        (Self::Coalescing, Self::Superseded),
        (Self::Coalescing, Self::Failed),
        (Self::Building, Self::Rehearsing),
        (Self::Building, Self::Failed),
        (Self::Building, Self::Superseded),
        (Self::Rehearsing, Self::Diffing),
        (Self::Rehearsing, Self::Failed),
        (Self::Rehearsing, Self::Superseded),
        (Self::Diffing, Self::CuttingOver),
        (Self::Diffing, Self::Failed),
        (Self::Diffing, Self::Superseded),
        (Self::CuttingOver, Self::Live),
        (Self::CuttingOver, Self::Failed),
        (Self::CuttingOver, Self::Reverted),
        (Self::Live, Self::Reverted),
        (Self::Live, Self::Superseded),
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Coalescing => "coalescing",
            Self::Building => "building",
            Self::Rehearsing => "rehearsing",
            Self::Diffing => "diffing",
            Self::CuttingOver => "cutting_over",
            Self::Live => "live",
            Self::Failed => "failed",
            Self::Reverted => "reverted",
            Self::Superseded => "superseded",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "coalescing" => Ok(Self::Coalescing),
            "building" => Ok(Self::Building),
            "rehearsing" => Ok(Self::Rehearsing),
            "diffing" => Ok(Self::Diffing),
            "cutting_over" => Ok(Self::CuttingOver),
            "live" => Ok(Self::Live),
            "failed" => Ok(Self::Failed),
            "reverted" => Ok(Self::Reverted),
            "superseded" => Ok(Self::Superseded),
            other => bail!("unknown Plane2State: {other}"),
        }
    }

    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Live | Self::Failed | Self::Reverted | Self::Superseded
        )
    }

    pub fn can_transition_to(self, next: Self) -> bool {
        Self::TRANSITIONS.contains(&(self, next))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseState {
    Active,
    Reclaiming,
    RetainedDirty,
    Reaped,
}

impl LeaseState {
    pub const ALL: &'static [Self] = &[
        Self::Active,
        Self::Reclaiming,
        Self::RetainedDirty,
        Self::Reaped,
    ];

    pub const TRANSITIONS: &'static [(Self, Self)] = &[
        (Self::Active, Self::Reclaiming),
        (Self::Active, Self::RetainedDirty),
        (Self::Active, Self::Reaped),
        (Self::RetainedDirty, Self::Reclaiming),
        (Self::RetainedDirty, Self::Reaped),
        (Self::Reclaiming, Self::Reaped),
        (Self::Reclaiming, Self::RetainedDirty),
        (Self::Reclaiming, Self::Active),
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Reclaiming => "reclaiming",
            Self::RetainedDirty => "retained_dirty",
            Self::Reaped => "reaped",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "active" => Ok(Self::Active),
            "reclaiming" => Ok(Self::Reclaiming),
            "retained_dirty" => Ok(Self::RetainedDirty),
            "reaped" => Ok(Self::Reaped),
            other => bail!("unknown LeaseState: {other}"),
        }
    }

    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Reaped)
    }

    pub fn can_transition_to(self, next: Self) -> bool {
        Self::TRANSITIONS.contains(&(self, next))
    }
}

pub const STANDALONE_VIEWS_SQL_V1: &str = "\
CREATE VIEW v1_delivery_stage_span AS
SELECT NULL AS span_id,
       NULL AS repository,
       NULL AS diff_id,
       NULL AS wave_id,
       NULL AS release_id,
       NULL AS machine_id,
       NULL AS stage_id,
       NULL AS started_ms,
       NULL AS ended_ms,
       NULL AS wall_ms,
       NULL AS cpu_user_ms,
       NULL AS cpu_sys_ms,
       NULL AS peak_rss_bytes,
       NULL AS io_bytes,
       NULL AS cache_hits,
       NULL AS cache_misses,
       NULL AS work_units_json,
       NULL AS replay_token
 WHERE 0;

CREATE VIEW v1_ci_sm_transition AS
SELECT NULL AS machine_id,
       NULL AS unit_id,
       NULL AS stage_id,
       NULL AS entered_at_ms,
       NULL AS exited_at_ms
 WHERE 0;

CREATE VIEW v1_ci_sm_active_unit AS
SELECT NULL AS machine_id,
       NULL AS unit_id,
       NULL AS stage_id,
       NULL AS entered_at_ms
 WHERE 0;

CREATE VIEW v1_ci_lease AS
SELECT NULL AS lease_id,
       NULL AS repository,
       NULL AS diff_id,
       NULL AS wave_id,
       NULL AS created_ms,
       NULL AS released_ms
 WHERE 0;

CREATE VIEW v1_ci_release AS
SELECT NULL AS release_id,
       NULL AS repository,
       NULL AS target_sha,
       NULL AS deployed_from_sha,
       NULL AS status,
       NULL AS coalesced_diff_count,
       NULL AS runner_binary_sha256,
       NULL AS plane2_stage_summary_json,
       NULL AS comparison_blob_sha256,
       NULL AS started_ms,
       NULL AS activated_ms,
       NULL AS auto_reverted
 WHERE 0;

CREATE VIEW v1_ci_receipt AS
SELECT NULL AS receipt_sha256,
       NULL AS diff_id,
       NULL AS repository,
       NULL AS git_sha,
       NULL AS tree_sha,
       NULL AS prior_sha,
       NULL AS job_id,
       NULL AS run_id,
       NULL AS attempt,
       NULL AS mode,
       NULL AS verdict,
       NULL AS runner_binary_sha256,
       NULL AS verification_policy_sha256,
       NULL AS author_provenance_json,
       NULL AS integrator_provenance_json,
       NULL AS provenance_status,
       NULL AS issued_ms,
       NULL AS verified_ms,
       NULL AS verdict_blob_sha256,
       NULL AS plane1_stage_summary_json,
       NULL AS work_units_json
 WHERE 0;
";

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS waves (
    wave_id TEXT PRIMARY KEY,
    repo TEXT NOT NULL,
    base_sha TEXT NOT NULL,
    head_sha TEXT,
    state TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS wave_publish_intents (
    wave_id TEXT PRIMARY KEY,
    repo TEXT NOT NULL,
    base_sha TEXT NOT NULL,
    candidate_sha TEXT NOT NULL,
    tree_sha TEXT NOT NULL,
    policy_sha256 TEXT NOT NULL,
    job_id INTEGER,
    created_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_wave_publish_intents_repo ON wave_publish_intents(repo);

CREATE TABLE IF NOT EXISTS release_breakers (
    breaker_id TEXT PRIMARY KEY,
    repo TEXT NOT NULL,
    culprit_sha TEXT NOT NULL,
    fenced_footprint_json TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    cleared_by_sha TEXT,
    reason TEXT NOT NULL DEFAULT '',
    created_ms INTEGER NOT NULL,
    cleared_ms INTEGER
);
CREATE INDEX IF NOT EXISTS idx_breakers_repo_active ON release_breakers(repo, active);

CREATE TABLE IF NOT EXISTS submissions (
    submission_id TEXT PRIMARY KEY,
    repo TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN (
        'queued','integrating','verifying','publishing',
        'landed','quarantined','superseded','cancelled','escalated'
    )),
    supersedes_id TEXT REFERENCES submissions(submission_id),
    repair_of_id TEXT REFERENCES submissions(submission_id),
    fixes_breaker_id TEXT REFERENCES release_breakers(breaker_id),
    task_id TEXT,
    branch TEXT NOT NULL,
    worktree_path TEXT,
    base_sha TEXT NOT NULL,
    head_sha TEXT NOT NULL,
    pin_ref TEXT NOT NULL,
    terminal_sha TEXT,
    wave_id TEXT REFERENCES waves(wave_id),
    deploy_state TEXT,
    intent_json TEXT NOT NULL DEFAULT '{}',
    reason TEXT NOT NULL DEFAULT '',
    created_ms INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_submissions_repo_state ON submissions(repo, state);
CREATE INDEX IF NOT EXISTS idx_submissions_task_branch ON submissions(repo, task_id, branch);

CREATE TABLE IF NOT EXISTS leases (
    lease_id TEXT PRIMARY KEY,
    repo TEXT NOT NULL,
    slug TEXT NOT NULL,
    worktree_path TEXT NOT NULL,
    target_dir TEXT NOT NULL,
    task_id TEXT,
    diff_id TEXT,
    wave_id TEXT,
    terminal_sha TEXT,
    cancelled INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL CHECK (state IN ('active','reclaiming','retained_dirty','reaped')),
    created_ms INTEGER NOT NULL,
    released_ms INTEGER,
    updated_ms INTEGER NOT NULL,
    UNIQUE(repo, slug)
);
CREATE INDEX IF NOT EXISTS idx_leases_repo_state ON leases(repo, state);

CREATE TABLE IF NOT EXISTS releases (
    release_id TEXT PRIMARY KEY,
    repo TEXT NOT NULL,
    target_sha TEXT NOT NULL,
    deployed_from_sha TEXT,
    stage TEXT NOT NULL CHECK (stage IN (
        'coalescing','building','rehearsing','diffing',
        'cutting_over','live','failed','reverted','superseded'
    )),
    coalesced_diff_count INTEGER NOT NULL DEFAULT 0,
    runner_binary_sha256 TEXT,
    plane2_stage_summary_json TEXT NOT NULL DEFAULT '{}',
    comparison_blob_sha256 TEXT,
    started_ms INTEGER NOT NULL,
    activated_ms INTEGER,
    auto_reverted INTEGER NOT NULL DEFAULT 0,
    updated_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_releases_repo_stage ON releases(repo, stage);

CREATE TABLE IF NOT EXISTS repo_controls (
    repo TEXT PRIMARY KEY,
    paused INTEGER NOT NULL DEFAULT 0,
    pause_reason TEXT,
    updated_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS delivery_stage_spans (
    span_id TEXT PRIMARY KEY,
    job_id INTEGER,
    repo TEXT NOT NULL,
    diff_id TEXT,
    wave_id TEXT,
    release_id TEXT,
    plane TEXT NOT NULL,
    stage TEXT NOT NULL,
    unit TEXT NOT NULL,
    started_ms INTEGER NOT NULL,
    ended_ms INTEGER,
    wall_ms INTEGER NOT NULL DEFAULT 0,
    cpu_user_ms INTEGER,
    cpu_sys_ms INTEGER,
    peak_rss_bytes INTEGER,
    io_bytes INTEGER,
    cache_hits INTEGER,
    cache_misses INTEGER,
    work_units_json TEXT NOT NULL DEFAULT '[]',
    replay_token TEXT
);
CREATE INDEX IF NOT EXISTS idx_spans_started ON delivery_stage_spans(started_ms);

CREATE TABLE IF NOT EXISTS sm_transitions (
    transition_id INTEGER PRIMARY KEY AUTOINCREMENT,
    machine_id TEXT NOT NULL,
    unit_id TEXT NOT NULL,
    from_stage TEXT,
    to_stage TEXT NOT NULL,
    attempt_id TEXT,
    entered_at_ms INTEGER NOT NULL,
    exited_at_ms INTEGER
);
CREATE INDEX IF NOT EXISTS idx_sm_active ON sm_transitions(machine_id, unit_id) WHERE exited_at_ms IS NULL;
CREATE INDEX IF NOT EXISTS idx_sm_exited ON sm_transitions(exited_at_ms);

CREATE TABLE IF NOT EXISTS receipts_index (
    receipt_sha256 TEXT PRIMARY KEY,
    diff_id TEXT,
    repo TEXT NOT NULL,
    git_sha TEXT NOT NULL,
    tree_sha TEXT NOT NULL,
    prior_sha TEXT NOT NULL,
    job_id INTEGER NOT NULL,
    run_id INTEGER NOT NULL,
    attempt INTEGER NOT NULL,
    mode TEXT NOT NULL,
    verdict TEXT NOT NULL,
    runner_binary_sha256 TEXT NOT NULL,
    verification_policy_sha256 TEXT NOT NULL,
    author_provenance_json TEXT,
    integrator_provenance_json TEXT,
    provenance_status TEXT,
    issued_ms INTEGER NOT NULL,
    verified_ms INTEGER,
    verdict_blob_sha256 TEXT,
    plane1_stage_summary_json TEXT NOT NULL DEFAULT '{}',
    work_units_json TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_receipts_repo_sha ON receipts_index(repo, git_sha);

CREATE TABLE IF NOT EXISTS events_outbox (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    repo TEXT NOT NULL,
    event_kind TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    occurred_ms INTEGER NOT NULL,
    acked INTEGER NOT NULL DEFAULT 0,
    ephemeral INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_outbox_acked_occurred ON events_outbox(acked, occurred_ms);

CREATE TABLE IF NOT EXISTS break_glass_challenges (
    challenge_id TEXT PRIMARY KEY,
    challenge_b64url TEXT NOT NULL UNIQUE,
    repo TEXT NOT NULL,
    sha TEXT NOT NULL,
    reason TEXT NOT NULL,
    ttl_secs INTEGER NOT NULL,
    rp_id TEXT NOT NULL,
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_bg_challenges_expires ON break_glass_challenges(expires_at);

CREATE TABLE IF NOT EXISTS passkey_sign_counts (
    credential_id TEXT PRIMARY KEY,
    sign_count INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS break_glass_exceptions (
    exception_id TEXT PRIMARY KEY,
    repo TEXT NOT NULL,
    git_ref TEXT NOT NULL,
    sha TEXT NOT NULL,
    reason TEXT NOT NULL,
    auth_method TEXT NOT NULL,
    auth_subject TEXT NOT NULL,
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    receipt_json TEXT NOT NULL,
    receipt_sha256 TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_bg_exceptions_repo_sha ON break_glass_exceptions(repo, sha, expires_at);

CREATE VIEW IF NOT EXISTS v1_delivery_stage_span AS
SELECT span_id,
       repo AS repository,
       diff_id,
       wave_id,
       release_id,
       plane AS machine_id,
       stage AS stage_id,
       started_ms,
       ended_ms,
       wall_ms,
       cpu_user_ms,
       cpu_sys_ms,
       peak_rss_bytes,
       io_bytes,
       cache_hits,
       cache_misses,
       work_units_json,
       replay_token
  FROM delivery_stage_spans;

CREATE VIEW IF NOT EXISTS v1_ci_sm_transition AS
SELECT machine_id,
       unit_id,
       to_stage AS stage_id,
       entered_at_ms,
       exited_at_ms
  FROM sm_transitions;

CREATE VIEW IF NOT EXISTS v1_ci_sm_active_unit AS
SELECT machine_id,
       unit_id,
       to_stage AS stage_id,
       entered_at_ms
  FROM sm_transitions
 WHERE exited_at_ms IS NULL;

CREATE VIEW IF NOT EXISTS v1_ci_lease AS
SELECT lease_id,
       repo AS repository,
       diff_id,
       wave_id,
       created_ms,
       released_ms
  FROM leases;

CREATE VIEW IF NOT EXISTS v1_ci_release AS
SELECT release_id,
       repo AS repository,
       target_sha,
       deployed_from_sha,
       stage AS status,
       coalesced_diff_count,
       runner_binary_sha256,
       plane2_stage_summary_json,
       comparison_blob_sha256,
       started_ms,
       activated_ms,
       auto_reverted
  FROM releases;

CREATE VIEW IF NOT EXISTS v1_ci_receipt AS
SELECT receipt_sha256,
       diff_id,
       repo AS repository,
       git_sha,
       tree_sha,
       prior_sha,
       job_id,
       run_id,
       attempt,
       mode,
       verdict,
       runner_binary_sha256,
       verification_policy_sha256,
       author_provenance_json,
       integrator_provenance_json,
       provenance_status,
       issued_ms,
       verified_ms,
       verdict_blob_sha256,
       plane1_stage_summary_json,
       work_units_json
  FROM receipts_index;
"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachineSpec {
    pub machine_id: String,
    pub states: Vec<String>,
    pub initial_state: String,
    pub terminal_states: Vec<String>,
    pub transitions: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachinesContractV1 {
    pub schema_version: u32,
    pub views_sha256: String,
    pub contract_sha256: String,
    pub machines: Vec<MachineSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContractExport {
    pub ok: bool,
    pub schema_version: u32,
    pub views_path: PathBuf,
    pub machines_path: PathBuf,
    pub views_sha256: String,
    pub machines_sha256: String,
    pub contract_sha256: String,
}

pub fn views_sql_v1() -> &'static str {
    STANDALONE_VIEWS_SQL_V1
}

pub fn views_sha256_v1() -> String {
    digest(views_sql_v1().as_bytes())
}

fn build_machine_specs() -> Vec<MachineSpec> {
    vec![
        MachineSpec {
            machine_id: MACHINE_PLANE1.to_owned(),
            states: Plane1State::ALL
                .iter()
                .map(|s| s.as_str().to_owned())
                .collect(),
            initial_state: Plane1State::Queued.as_str().to_owned(),
            terminal_states: Plane1State::ALL
                .iter()
                .filter(|s| s.is_terminal())
                .map(|s| s.as_str().to_owned())
                .collect(),
            transitions: Plane1State::TRANSITIONS
                .iter()
                .map(|(a, b)| (a.as_str().to_owned(), b.as_str().to_owned()))
                .collect(),
        },
        MachineSpec {
            machine_id: MACHINE_PLANE2.to_owned(),
            states: Plane2State::ALL
                .iter()
                .map(|s| s.as_str().to_owned())
                .collect(),
            initial_state: Plane2State::Coalescing.as_str().to_owned(),
            terminal_states: Plane2State::ALL
                .iter()
                .filter(|s| s.is_terminal())
                .map(|s| s.as_str().to_owned())
                .collect(),
            transitions: Plane2State::TRANSITIONS
                .iter()
                .map(|(a, b)| (a.as_str().to_owned(), b.as_str().to_owned()))
                .collect(),
        },
        MachineSpec {
            machine_id: MACHINE_LEASE.to_owned(),
            states: LeaseState::ALL
                .iter()
                .map(|s| s.as_str().to_owned())
                .collect(),
            initial_state: LeaseState::Active.as_str().to_owned(),
            terminal_states: LeaseState::ALL
                .iter()
                .filter(|s| s.is_terminal())
                .map(|s| s.as_str().to_owned())
                .collect(),
            transitions: LeaseState::TRANSITIONS
                .iter()
                .map(|(a, b)| (a.as_str().to_owned(), b.as_str().to_owned()))
                .collect(),
        },
    ]
}

pub fn machines_contract_v1() -> MachinesContractV1 {
    let views_sha256 = views_sha256_v1();
    let machines = build_machine_specs();
    let hash_input = json!({
        "schema_version": CONTRACT_SCHEMA_VERSION,
        "views_sha256": views_sha256,
        "machines": machines,
    });
    let contract_sha256 = digest(&serde_json::to_vec(&hash_input).expect("canonical json"));
    MachinesContractV1 {
        schema_version: CONTRACT_SCHEMA_VERSION,
        views_sha256,
        contract_sha256,
        machines,
    }
}

pub fn contract_sha256_v1() -> String {
    machines_contract_v1().contract_sha256
}

pub fn export_contract(out_dir: &Path) -> Result<ContractExport> {
    fs::create_dir_all(out_dir)?;
    let views_path = out_dir.join("local-ci-views.v1.sql");
    let machines_path = out_dir.join("local-ci-machines.v1.json");
    let views_bytes = views_sql_v1().as_bytes();
    let contract = machines_contract_v1();
    let mut machines_bytes = serde_json::to_vec_pretty(&contract)?;
    machines_bytes.push(b'\n');
    atomic(&views_path, views_bytes, 0o644)?;
    atomic(&machines_path, &machines_bytes, 0o644)?;
    Ok(ContractExport {
        ok: true,
        schema_version: CONTRACT_SCHEMA_VERSION,
        views_path,
        machines_path,
        views_sha256: contract.views_sha256,
        machines_sha256: digest(&machines_bytes),
        contract_sha256: contract.contract_sha256,
    })
}

pub struct EventBus {
    seq: Mutex<u64>,
    changed: Condvar,
    closed: AtomicBool,
}

impl EventBus {
    pub fn new(initial_seq: u64) -> Self {
        Self {
            seq: Mutex::new(initial_seq),
            changed: Condvar::new(),
            closed: AtomicBool::new(false),
        }
    }

    pub fn current_seq(&self) -> u64 {
        *self.seq.lock().unwrap()
    }

    pub fn publish(&self, seq: u64) {
        let mut guard = self.seq.lock().unwrap();
        if seq > *guard {
            *guard = seq;
            self.changed.notify_all();
        }
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        let _guard = self.seq.lock().unwrap();
        self.changed.notify_all();
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn wait_for_seq(&self, since_seq: u64, timeout: Option<Duration>) -> u64 {
        let mut guard = self.seq.lock().unwrap();
        if *guard > since_seq || self.closed.load(Ordering::Acquire) {
            return *guard;
        }
        match timeout {
            Some(limit) => {
                let deadline = Instant::now() + limit;
                while *guard <= since_seq && !self.closed.load(Ordering::Acquire) {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    let (next, result) = self.changed.wait_timeout(guard, remaining).unwrap();
                    guard = next;
                    if result.timed_out() {
                        break;
                    }
                }
            }
            None => {
                while *guard <= since_seq && !self.closed.load(Ordering::Acquire) {
                    guard = self.changed.wait(guard).unwrap();
                }
            }
        }
        *guard
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WaveRow {
    pub wave_id: String,
    pub repo: String,
    pub base_sha: String,
    pub head_sha: Option<String>,
    pub state: String,
    pub created_ms: u64,
    pub updated_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WavePublishIntent {
    pub wave_id: String,
    pub repo: String,
    pub base_sha: String,
    pub candidate_sha: String,
    pub tree_sha: String,
    pub policy_sha256: String,
    pub job_id: Option<u64>,
    pub created_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmissionRow {
    pub submission_id: String,
    pub repo: String,
    pub state: Plane1State,
    pub supersedes_id: Option<String>,
    pub repair_of_id: Option<String>,
    pub fixes_breaker_id: Option<String>,
    pub task_id: Option<String>,
    pub branch: String,
    pub worktree_path: Option<String>,
    pub base_sha: String,
    pub head_sha: String,
    pub pin_ref: String,
    pub terminal_sha: Option<String>,
    pub wave_id: Option<String>,
    pub deploy_state: Option<String>,
    pub intent_json: String,
    pub reason: String,
    pub created_ms: u64,
    pub updated_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaseRow {
    pub lease_id: String,
    pub repo: String,
    pub slug: String,
    pub worktree_path: String,
    pub target_dir: String,
    pub task_id: Option<String>,
    pub diff_id: Option<String>,
    pub wave_id: Option<String>,
    pub terminal_sha: Option<String>,
    pub cancelled: bool,
    pub state: LeaseState,
    pub created_ms: u64,
    pub released_ms: Option<u64>,
    pub updated_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseRow {
    pub release_id: String,
    pub repo: String,
    pub target_sha: String,
    pub deployed_from_sha: Option<String>,
    pub stage: Plane2State,
    pub coalesced_diff_count: u64,
    pub runner_binary_sha256: Option<String>,
    pub plane2_stage_summary_json: String,
    pub comparison_blob_sha256: Option<String>,
    pub started_ms: u64,
    pub activated_ms: Option<u64>,
    pub auto_reverted: bool,
    pub updated_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BreakerRow {
    pub breaker_id: String,
    pub repo: String,
    pub culprit_sha: String,
    pub fenced_footprint: Vec<String>,
    pub active: bool,
    pub cleared_by_sha: Option<String>,
    pub reason: String,
    pub created_ms: u64,
    pub cleared_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoControlRow {
    pub repo: String,
    pub paused: bool,
    pub pause_reason: Option<String>,
    pub updated_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboxEvent {
    pub seq: u64,
    pub repo: String,
    pub event_kind: String,
    pub payload: Value,
    pub occurred_ms: u64,
    pub acked: bool,
    pub ephemeral: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StageSpanInput {
    pub span_id: String,
    pub job_id: Option<u64>,
    pub repo: String,
    pub diff_id: Option<String>,
    pub wave_id: Option<String>,
    pub release_id: Option<String>,
    pub plane: String,
    pub stage: String,
    pub unit: String,
    pub started_ms: u64,
    pub ended_ms: Option<u64>,
    pub wall_ms: u64,
    pub cpu_user_ms: Option<u64>,
    pub cpu_sys_ms: Option<u64>,
    pub peak_rss_bytes: Option<u64>,
    pub io_bytes: Option<u64>,
    pub cache_hits: Option<u64>,
    pub cache_misses: Option<u64>,
    pub work_units_json: String,
    pub replay_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReceiptIndexInput {
    pub receipt_sha256: String,
    pub diff_id: Option<String>,
    pub repo: String,
    pub git_sha: String,
    pub tree_sha: String,
    pub prior_sha: String,
    pub job_id: u64,
    pub run_id: u64,
    pub attempt: u32,
    pub mode: String,
    pub verdict: String,
    pub runner_binary_sha256: String,
    pub verification_policy_sha256: String,
    pub author_provenance_json: Option<String>,
    pub integrator_provenance_json: Option<String>,
    pub provenance_status: Option<String>,
    pub issued_ms: u64,
    pub verified_ms: Option<u64>,
    pub verdict_blob_sha256: Option<String>,
    pub plane1_stage_summary_json: String,
    pub work_units_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewSubmission {
    pub submission_id: String,
    pub repo: String,
    pub repair_of_id: Option<String>,
    pub fixes_breaker_id: Option<String>,
    pub task_id: Option<String>,
    pub branch: String,
    pub worktree_path: Option<String>,
    pub base_sha: String,
    pub head_sha: String,
    pub pin_ref: String,
    pub deploy_state: Option<String>,
    pub intent_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewLease {
    pub lease_id: String,
    pub repo: String,
    pub slug: String,
    pub worktree_path: String,
    pub target_dir: String,
    pub task_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PruneRingReport {
    pub cutoff_ms: u64,
    pub deleted_spans: usize,
    pub deleted_transitions: usize,
    pub deleted_outbox: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BreakGlassChallengeRow {
    pub challenge_id: String,
    pub challenge_b64url: String,
    pub repo: String,
    pub sha: String,
    pub reason: String,
    pub ttl_secs: u64,
    pub rp_id: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub consumed_at: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BreakGlassExceptionRow {
    pub exception_id: String,
    pub repo: String,
    pub git_ref: String,
    pub sha: String,
    pub reason: String,
    pub auth_method: String,
    pub auth_subject: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub receipt_json: String,
    pub receipt_sha256: String,
}

pub struct Store {
    path: PathBuf,
    conn: Mutex<Connection>,
}

pub struct StoreReadOnly {
    conn: Connection,
}

pub fn db_path(data_dir: &Path) -> PathBuf {
    data_dir.join("local-ci.db")
}

fn open_writable_connection(path: &Path) -> Result<Connection> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)
        .with_context(|| format!("opening SQLite store {}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;",
    )?;
    conn.execute_batch(SCHEMA_SQL)?;
    for suffix in ["-wal", "-shm"] {
        let sidecar = PathBuf::from(format!("{}{suffix}", path.display()));
        if sidecar.try_exists()? {
            let _ = fs::set_permissions(&sidecar, fs::Permissions::from_mode(0o600));
        }
    }
    Ok(conn)
}

struct SmEdge<'a> {
    machine_id: &'a str,
    unit_id: &'a str,
    from_stage: Option<&'a str>,
    to_stage: &'a str,
    attempt_id: Option<&'a str>,
    ts_ms: u64,
    terminal: bool,
}

fn record_sm_transition(tx: &rusqlite::Transaction<'_>, edge: SmEdge<'_>) -> Result<()> {
    tx.execute(
        "UPDATE sm_transitions
            SET exited_at_ms = ?1
          WHERE machine_id = ?2 AND unit_id = ?3 AND exited_at_ms IS NULL",
        params![edge.ts_ms as i64, edge.machine_id, edge.unit_id],
    )?;
    let exited: Option<i64> = if edge.terminal {
        Some(edge.ts_ms as i64)
    } else {
        None
    };
    tx.execute(
        "INSERT INTO sm_transitions (machine_id, unit_id, from_stage, to_stage, attempt_id, entered_at_ms, exited_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            edge.machine_id,
            edge.unit_id,
            edge.from_stage,
            edge.to_stage,
            edge.attempt_id,
            edge.ts_ms as i64,
            exited
        ],
    )?;
    Ok(())
}

fn push_outbox_event(
    tx: &rusqlite::Transaction<'_>,
    repo: &str,
    event_kind: &str,
    payload: &Value,
    occurred_ms: u64,
    ephemeral: bool,
) -> Result<u64> {
    let payload_json = serde_json::to_string(payload)?;
    tx.execute(
        "INSERT INTO events_outbox (repo, event_kind, payload_json, occurred_ms, acked, ephemeral)
         VALUES (?1, ?2, ?3, ?4, 0, ?5)",
        params![
            repo,
            event_kind,
            payload_json,
            occurred_ms as i64,
            i32::from(ephemeral)
        ],
    )?;
    Ok(tx.last_insert_rowid() as u64)
}

fn parse_submission(row: &rusqlite::Row<'_>) -> rusqlite::Result<SubmissionRow> {
    let state_str: String = row.get(2)?;
    let state = Plane1State::parse(&state_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            2,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                e.to_string(),
            )),
        )
    })?;
    Ok(SubmissionRow {
        submission_id: row.get(0)?,
        repo: row.get(1)?,
        state,
        supersedes_id: row.get(3)?,
        repair_of_id: row.get(4)?,
        fixes_breaker_id: row.get(5)?,
        task_id: row.get(6)?,
        branch: row.get(7)?,
        worktree_path: row.get(8)?,
        base_sha: row.get(9)?,
        head_sha: row.get(10)?,
        pin_ref: row.get(11)?,
        terminal_sha: row.get(12)?,
        wave_id: row.get(13)?,
        deploy_state: row.get(14)?,
        intent_json: row.get(15)?,
        reason: row.get(16)?,
        created_ms: row.get::<_, i64>(17)? as u64,
        updated_ms: row.get::<_, i64>(18)? as u64,
    })
}

fn parse_lease(row: &rusqlite::Row<'_>) -> rusqlite::Result<LeaseRow> {
    let state_str: String = row.get(10)?;
    let state = LeaseState::parse(&state_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            10,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                e.to_string(),
            )),
        )
    })?;
    Ok(LeaseRow {
        lease_id: row.get(0)?,
        repo: row.get(1)?,
        slug: row.get(2)?,
        worktree_path: row.get(3)?,
        target_dir: row.get(4)?,
        task_id: row.get(5)?,
        diff_id: row.get(6)?,
        wave_id: row.get(7)?,
        terminal_sha: row.get(8)?,
        cancelled: row.get::<_, i64>(9)? != 0,
        state,
        created_ms: row.get::<_, i64>(11)? as u64,
        released_ms: row.get::<_, Option<i64>>(12)?.map(|v| v as u64),
        updated_ms: row.get::<_, i64>(13)? as u64,
    })
}

fn parse_release(row: &rusqlite::Row<'_>) -> rusqlite::Result<ReleaseRow> {
    let stage_str: String = row.get(4)?;
    let stage = Plane2State::parse(&stage_str).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            4,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                e.to_string(),
            )),
        )
    })?;
    Ok(ReleaseRow {
        release_id: row.get(0)?,
        repo: row.get(1)?,
        target_sha: row.get(2)?,
        deployed_from_sha: row.get(3)?,
        stage,
        coalesced_diff_count: row.get::<_, i64>(5)? as u64,
        runner_binary_sha256: row.get(6)?,
        plane2_stage_summary_json: row.get(7)?,
        comparison_blob_sha256: row.get(8)?,
        started_ms: row.get::<_, i64>(9)? as u64,
        activated_ms: row.get::<_, Option<i64>>(10)?.map(|v| v as u64),
        auto_reverted: row.get::<_, i64>(11)? != 0,
        updated_ms: row.get::<_, i64>(12)? as u64,
    })
}

fn parse_breaker(row: &rusqlite::Row<'_>) -> rusqlite::Result<BreakerRow> {
    let fp_json: String = row.get(3)?;
    let fenced_footprint: Vec<String> = serde_json::from_str(&fp_json).unwrap_or_default();
    Ok(BreakerRow {
        breaker_id: row.get(0)?,
        repo: row.get(1)?,
        culprit_sha: row.get(2)?,
        fenced_footprint,
        active: row.get::<_, i64>(4)? != 0,
        cleared_by_sha: row.get(5)?,
        reason: row.get(6)?,
        created_ms: row.get::<_, i64>(7)? as u64,
        cleared_ms: row.get::<_, Option<i64>>(8)?.map(|v| v as u64),
    })
}

fn parse_wave(row: &rusqlite::Row<'_>) -> rusqlite::Result<WaveRow> {
    Ok(WaveRow {
        wave_id: row.get(0)?,
        repo: row.get(1)?,
        base_sha: row.get(2)?,
        head_sha: row.get(3)?,
        state: row.get(4)?,
        created_ms: row.get::<_, i64>(5)? as u64,
        updated_ms: row.get::<_, i64>(6)? as u64,
    })
}

const WAVE_COLS: &str = "wave_id, repo, base_sha, head_sha, state, created_ms, updated_ms";

const SUBMISSION_COLS: &str = "\
submission_id, repo, state, supersedes_id, repair_of_id, fixes_breaker_id, task_id, branch, \
worktree_path, base_sha, head_sha, pin_ref, terminal_sha, wave_id, deploy_state, intent_json, \
reason, created_ms, updated_ms";

const LEASE_COLS: &str = "\
lease_id, repo, slug, worktree_path, target_dir, task_id, diff_id, wave_id, terminal_sha, \
cancelled, state, created_ms, released_ms, updated_ms";

const RELEASE_COLS: &str = "\
release_id, repo, target_sha, deployed_from_sha, stage, coalesced_diff_count, \
runner_binary_sha256, plane2_stage_summary_json, comparison_blob_sha256, started_ms, \
activated_ms, auto_reverted, updated_ms";

const BREAKER_COLS: &str = "\
breaker_id, repo, culprit_sha, fenced_footprint_json, active, cleared_by_sha, reason, \
created_ms, cleared_ms";

const BG_CHALLENGE_COLS: &str = "\
challenge_id, challenge_b64url, repo, sha, reason, ttl_secs, rp_id, issued_at, expires_at, consumed_at";

const BG_EXCEPTION_COLS: &str = "\
exception_id, repo, git_ref, sha, reason, auth_method, auth_subject, issued_at, expires_at, receipt_json, receipt_sha256";

fn parse_bg_challenge(row: &rusqlite::Row<'_>) -> rusqlite::Result<BreakGlassChallengeRow> {
    Ok(BreakGlassChallengeRow {
        challenge_id: row.get(0)?,
        challenge_b64url: row.get(1)?,
        repo: row.get(2)?,
        sha: row.get(3)?,
        reason: row.get(4)?,
        ttl_secs: row.get::<_, i64>(5)? as u64,
        rp_id: row.get(6)?,
        issued_at: row.get::<_, i64>(7)? as u64,
        expires_at: row.get::<_, i64>(8)? as u64,
        consumed_at: row.get::<_, Option<i64>>(9)?.map(|v| v as u64),
    })
}

fn parse_bg_exception(row: &rusqlite::Row<'_>) -> rusqlite::Result<BreakGlassExceptionRow> {
    Ok(BreakGlassExceptionRow {
        exception_id: row.get(0)?,
        repo: row.get(1)?,
        git_ref: row.get(2)?,
        sha: row.get(3)?,
        reason: row.get(4)?,
        auth_method: row.get(5)?,
        auth_subject: row.get(6)?,
        issued_at: row.get::<_, i64>(7)? as u64,
        expires_at: row.get::<_, i64>(8)? as u64,
        receipt_json: row.get(9)?,
        receipt_sha256: row.get(10)?,
    })
}

impl StoreReadOnly {
    pub fn open(path: &Path) -> Result<Self> {
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags)
            .with_context(|| format!("opening read-only SQLite store {}", path.display()))?;
        conn.execute_batch("PRAGMA query_only = ON; PRAGMA busy_timeout = 5000;")?;
        Ok(Self { conn })
    }

    pub fn open_if_exists(path: &Path) -> Result<Option<Self>> {
        if !path.try_exists()? {
            return Ok(None);
        }
        Self::open(path).map(Some)
    }

    pub fn list_submissions(&self, repo: Option<&str>) -> Result<Vec<SubmissionRow>> {
        let mut out = Vec::new();
        if let Some(repo) = repo {
            let mut stmt = self.conn.prepare(&format!(
                "SELECT {SUBMISSION_COLS} FROM submissions WHERE repo = ?1 ORDER BY created_ms DESC, submission_id DESC"
            ))?;
            let rows = stmt.query_map(params![repo], parse_submission)?;
            for row in rows {
                out.push(row?);
            }
        } else {
            let mut stmt = self.conn.prepare(&format!(
                "SELECT {SUBMISSION_COLS} FROM submissions ORDER BY created_ms DESC, submission_id DESC"
            ))?;
            let rows = stmt.query_map([], parse_submission)?;
            for row in rows {
                out.push(row?);
            }
        }
        Ok(out)
    }

    pub fn get_submission(&self, submission_id: &str) -> Result<Option<SubmissionRow>> {
        self.conn
            .query_row(
                &format!("SELECT {SUBMISSION_COLS} FROM submissions WHERE submission_id = ?1"),
                params![submission_id],
                parse_submission,
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn list_waves(&self, repo: Option<&str>) -> Result<Vec<WaveRow>> {
        let mut out = Vec::new();
        if let Some(repo) = repo {
            let mut stmt = self.conn.prepare(&format!(
                "SELECT {WAVE_COLS} FROM waves WHERE repo = ?1 ORDER BY created_ms ASC, wave_id ASC"
            ))?;
            let rows = stmt.query_map(params![repo], parse_wave)?;
            for row in rows {
                out.push(row?);
            }
        } else {
            let mut stmt = self.conn.prepare(&format!(
                "SELECT {WAVE_COLS} FROM waves ORDER BY created_ms ASC, wave_id ASC"
            ))?;
            let rows = stmt.query_map([], parse_wave)?;
            for row in rows {
                out.push(row?);
            }
        }
        Ok(out)
    }

    pub fn list_queued_submissions(&self, repo: &str) -> Result<Vec<SubmissionRow>> {
        let mut out = Vec::new();
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {SUBMISSION_COLS} FROM submissions
              WHERE repo = ?1 AND state = 'queued'
              ORDER BY created_ms ASC, submission_id ASC"
        ))?;
        let rows = stmt.query_map(params![repo], parse_submission)?;
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn list_pending_release_submissions(&self, repo: &str) -> Result<Vec<SubmissionRow>> {
        let mut out = Vec::new();
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {SUBMISSION_COLS} FROM submissions
              WHERE repo = ?1
                AND state = 'landed'
                AND COALESCE(deploy_state, 'pending') NOT IN ('live', 'reverted', 'failed')
              ORDER BY updated_ms ASC, submission_id ASC"
        ))?;
        let rows = stmt.query_map(params![repo], parse_submission)?;
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn list_wave_submissions(&self, wave_id: &str) -> Result<Vec<SubmissionRow>> {
        let mut out = Vec::new();
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {SUBMISSION_COLS} FROM submissions
              WHERE wave_id = ?1
              ORDER BY created_ms ASC, submission_id ASC"
        ))?;
        let rows = stmt.query_map(params![wave_id], parse_submission)?;
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn find_descendant_submissions(&self, submission_id: &str) -> Result<Vec<SubmissionRow>> {
        let mut out = Vec::new();
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {SUBMISSION_COLS} FROM submissions
              WHERE supersedes_id = ?1 OR repair_of_id = ?1
              ORDER BY created_ms ASC, submission_id ASC"
        ))?;
        let rows = stmt.query_map(params![submission_id], parse_submission)?;
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn list_publishing_intents(&self, repo: Option<&str>) -> Result<Vec<WavePublishIntent>> {
        let map_row = |row: &rusqlite::Row<'_>| -> rusqlite::Result<WavePublishIntent> {
            Ok(WavePublishIntent {
                wave_id: row.get(0)?,
                repo: row.get(1)?,
                base_sha: row.get(2)?,
                candidate_sha: row.get(3)?,
                tree_sha: row.get(4)?,
                policy_sha256: row.get(5)?,
                job_id: row.get::<_, Option<i64>>(6)?.map(|v| v as u64),
                created_ms: row.get::<_, i64>(7)? as u64,
            })
        };
        let mut out = Vec::new();
        if let Some(repo) = repo {
            let mut stmt = self.conn.prepare(
                "SELECT wave_id, repo, base_sha, candidate_sha, tree_sha, policy_sha256, job_id, created_ms
                   FROM wave_publish_intents
                  WHERE repo = ?1
                  ORDER BY created_ms ASC, wave_id ASC",
            )?;
            let rows = stmt.query_map(params![repo], map_row)?;
            for row in rows {
                out.push(row?);
            }
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT wave_id, repo, base_sha, candidate_sha, tree_sha, policy_sha256, job_id, created_ms
                   FROM wave_publish_intents
                  ORDER BY created_ms ASC, wave_id ASC",
            )?;
            let rows = stmt.query_map([], map_row)?;
            for row in rows {
                out.push(row?);
            }
        }
        Ok(out)
    }

    pub fn has_landed_wave_for_sha(&self, repo: &str, sha: &str) -> Result<bool> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM waves WHERE repo = ?1 AND state = 'landed' AND head_sha = ?2",
            params![repo, sha],
            |r| r.get(0),
        )?;
        Ok(count > 0)
    }

    pub fn has_publishing_intent_for_sha(&self, repo: &str, sha: &str) -> Result<bool> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM wave_publish_intents WHERE repo = ?1 AND candidate_sha = ?2",
            params![repo, sha],
            |r| r.get(0),
        )?;
        Ok(count > 0)
    }

    pub fn has_unsigned_main_event_for_sha(&self, repo: &str, sha: &str) -> Result<bool> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM events_outbox
              WHERE repo = ?1
                AND event_kind = 'unsigned_main_advance'
                AND json_extract(payload_json, '$.tip') = ?2",
            params![repo, sha],
            |r| r.get(0),
        )?;
        Ok(count > 0)
    }

    pub fn get_release(&self, release_id: &str) -> Result<Option<ReleaseRow>> {
        self.conn
            .query_row(
                &format!("SELECT {RELEASE_COLS} FROM releases WHERE release_id = ?1"),
                params![release_id],
                parse_release,
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn latest_landed_wave_head(&self, repo: &str) -> Result<Option<String>> {
        self.conn
            .query_row(
                "SELECT head_sha FROM waves
                  WHERE repo = ?1 AND state = 'landed' AND head_sha IS NOT NULL
                  ORDER BY updated_ms DESC, rowid DESC
                  LIMIT 1",
                params![repo],
                |r| r.get(0),
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn latest_live_release(&self, repo: &str) -> Result<Option<ReleaseRow>> {
        self.conn
            .query_row(
                &format!(
                    "SELECT {RELEASE_COLS} FROM releases
                      WHERE repo = ?1 AND stage = 'live'
                      ORDER BY COALESCE(activated_ms, updated_ms) DESC, rowid DESC
                      LIMIT 1"
                ),
                params![repo],
                parse_release,
            )
            .optional()
            .map_err(Into::into)
    }

    pub fn consecutive_release_failures(&self, repo: &str) -> Result<usize> {
        let mut stmt = self.conn.prepare(
            "SELECT stage FROM releases WHERE repo = ?1 ORDER BY started_ms DESC, rowid DESC",
        )?;
        let rows = stmt.query_map(params![repo], |r| r.get::<_, String>(0))?;
        let mut count = 0usize;
        for row in rows {
            match row?.as_str() {
                "reverted" | "failed" => count += 1,
                "live" => break,
                _ => {}
            }
        }
        Ok(count)
    }

    pub fn list_leases(&self, repo: Option<&str>) -> Result<Vec<LeaseRow>> {
        let mut out = Vec::new();
        if let Some(repo) = repo {
            let mut stmt = self.conn.prepare(&format!(
                "SELECT {LEASE_COLS} FROM leases WHERE repo = ?1 ORDER BY created_ms DESC, lease_id DESC"
            ))?;
            let rows = stmt.query_map(params![repo], parse_lease)?;
            for row in rows {
                out.push(row?);
            }
        } else {
            let mut stmt = self.conn.prepare(&format!(
                "SELECT {LEASE_COLS} FROM leases ORDER BY created_ms DESC, lease_id DESC"
            ))?;
            let rows = stmt.query_map([], parse_lease)?;
            for row in rows {
                out.push(row?);
            }
        }
        Ok(out)
    }

    pub fn list_releases(&self, repo: Option<&str>) -> Result<Vec<ReleaseRow>> {
        let mut out = Vec::new();
        if let Some(repo) = repo {
            let mut stmt = self.conn.prepare(&format!(
                "SELECT {RELEASE_COLS} FROM releases WHERE repo = ?1 ORDER BY started_ms DESC, release_id DESC"
            ))?;
            let rows = stmt.query_map(params![repo], parse_release)?;
            for row in rows {
                out.push(row?);
            }
        } else {
            let mut stmt = self.conn.prepare(&format!(
                "SELECT {RELEASE_COLS} FROM releases ORDER BY started_ms DESC, release_id DESC"
            ))?;
            let rows = stmt.query_map([], parse_release)?;
            for row in rows {
                out.push(row?);
            }
        }
        Ok(out)
    }

    pub fn list_breakers(&self, repo: Option<&str>, active_only: bool) -> Result<Vec<BreakerRow>> {
        let mut out = Vec::new();
        let sql = match (repo.is_some(), active_only) {
            (true, true) => format!(
                "SELECT {BREAKER_COLS} FROM release_breakers WHERE repo = ?1 AND active = 1 ORDER BY created_ms DESC"
            ),
            (true, false) => format!(
                "SELECT {BREAKER_COLS} FROM release_breakers WHERE repo = ?1 ORDER BY created_ms DESC"
            ),
            (false, true) => format!(
                "SELECT {BREAKER_COLS} FROM release_breakers WHERE active = 1 ORDER BY created_ms DESC"
            ),
            (false, false) => format!(
                "SELECT {BREAKER_COLS} FROM release_breakers ORDER BY created_ms DESC"
            ),
        };
        let mut stmt = self.conn.prepare(&sql)?;
        if let Some(repo) = repo {
            let rows = stmt.query_map(params![repo], parse_breaker)?;
            for row in rows {
                out.push(row?);
            }
        } else {
            let rows = stmt.query_map([], parse_breaker)?;
            for row in rows {
                out.push(row?);
            }
        }
        Ok(out)
    }

    pub fn repo_controls(&self, repo: Option<&str>) -> Result<Vec<RepoControlRow>> {
        let mut out = Vec::new();
        let map_row = |row: &rusqlite::Row<'_>| -> rusqlite::Result<RepoControlRow> {
            Ok(RepoControlRow {
                repo: row.get(0)?,
                paused: row.get::<_, i64>(1)? != 0,
                pause_reason: row.get(2)?,
                updated_ms: row.get::<_, i64>(3)? as u64,
            })
        };
        if let Some(repo) = repo {
            let mut stmt = self.conn.prepare(
                "SELECT repo, paused, pause_reason, updated_ms FROM repo_controls WHERE repo = ?1",
            )?;
            let rows = stmt.query_map(params![repo], map_row)?;
            for row in rows {
                out.push(row?);
            }
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT repo, paused, pause_reason, updated_ms FROM repo_controls ORDER BY repo",
            )?;
            let rows = stmt.query_map([], map_row)?;
            for row in rows {
                out.push(row?);
            }
        }
        Ok(out)
    }

    pub fn events_since(
        &self,
        since_seq: u64,
        include_ephemeral: bool,
        limit: usize,
    ) -> Result<Vec<OutboxEvent>> {
        let sql = if include_ephemeral {
            "SELECT seq, repo, event_kind, payload_json, occurred_ms, acked, ephemeral
               FROM events_outbox
              WHERE seq > ?1
              ORDER BY seq ASC
              LIMIT ?2"
        } else {
            "SELECT seq, repo, event_kind, payload_json, occurred_ms, acked, ephemeral
               FROM events_outbox
              WHERE seq > ?1 AND ephemeral = 0
              ORDER BY seq ASC
              LIMIT ?2"
        };
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map(params![since_seq as i64, limit as i64], |row| {
            let payload_str: String = row.get(3)?;
            let payload: Value =
                serde_json::from_str(&payload_str).unwrap_or(Value::String(payload_str));
            Ok(OutboxEvent {
                seq: row.get::<_, i64>(0)? as u64,
                repo: row.get(1)?,
                event_kind: row.get(2)?,
                payload,
                occurred_ms: row.get::<_, i64>(4)? as u64,
                acked: row.get::<_, i64>(5)? != 0,
                ephemeral: row.get::<_, i64>(6)? != 0,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn max_event_seq(&self) -> Result<u64> {
        let seq: i64 = self.conn.query_row(
            "SELECT COALESCE(MAX(seq), 0) FROM events_outbox",
            [],
            |row| row.get(0),
        )?;
        Ok(seq as u64)
    }

    pub fn row_counts(&self) -> Result<(u64, u64, u64)> {
        let events: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM events_outbox", [], |r| r.get(0))?;
        let transitions: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM sm_transitions", [], |r| r.get(0))?;
        let submissions: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM submissions", [], |r| r.get(0))?;
        Ok((events as u64, transitions as u64, submissions as u64))
    }

    pub fn list_break_glass_exceptions(
        &self,
        repo: Option<&str>,
        sha: Option<&str>,
        active_at_secs: Option<u64>,
    ) -> Result<Vec<BreakGlassExceptionRow>> {
        let mut clauses = Vec::new();
        let mut values: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(r) = repo {
            clauses.push(format!("repo = ?{}", values.len() + 1));
            values.push(rusqlite::types::Value::Text(r.to_owned()));
        }
        if let Some(s) = sha {
            clauses.push(format!("sha = ?{}", values.len() + 1));
            values.push(rusqlite::types::Value::Text(s.to_owned()));
        }
        if let Some(now_s) = active_at_secs {
            clauses.push(format!("expires_at > ?{}", values.len() + 1));
            values.push(rusqlite::types::Value::Integer(now_s as i64));
        }
        let where_sql = if clauses.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", clauses.join(" AND "))
        };
        let sql = format!(
            "SELECT {BG_EXCEPTION_COLS} FROM break_glass_exceptions{where_sql} ORDER BY issued_at DESC, exception_id DESC"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(values), parse_bg_exception)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = open_writable_connection(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            conn: Mutex::new(conn),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn open_readonly(&self) -> Result<StoreReadOnly> {
        StoreReadOnly::open(&self.path)
    }

    pub fn max_event_seq(&self) -> Result<u64> {
        let conn = self.conn.lock().unwrap();
        let seq: i64 =
            conn.query_row("SELECT COALESCE(MAX(seq), 0) FROM events_outbox", [], |r| {
                r.get(0)
            })?;
        Ok(seq as u64)
    }

    pub fn emit_event(
        &self,
        repo: &str,
        event_kind: &str,
        payload: &Value,
        ephemeral: bool,
    ) -> Result<u64> {
        let ts = now_ms();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let seq = push_outbox_event(&tx, repo, event_kind, payload, ts, ephemeral)?;
        tx.commit()?;
        Ok(seq)
    }

    pub fn submit_conveyor(
        &self,
        req: NewSubmission,
        touched_paths: &[String],
    ) -> Result<(SubmissionRow, Option<String>, u64)> {
        let ts = now_ms();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

        // Check active release breakers for this repo.
        let mut active_breakers = Vec::new();
        {
            let mut stmt = tx.prepare(&format!(
                "SELECT {BREAKER_COLS} FROM release_breakers WHERE repo = ?1 AND active = 1 ORDER BY created_ms ASC"
            ))?;
            let rows = stmt.query_map(params![&req.repo], parse_breaker)?;
            for row in rows {
                active_breakers.push(row?);
            }
        }
        if let Some(fix_id) = &req.fixes_breaker_id {
            ensure!(
                active_breakers.iter().any(|b| &b.breaker_id == fix_id),
                "breaker {fix_id} is not active for repo {}",
                req.repo
            );
        }
        for breaker in &active_breakers {
            if req.fixes_breaker_id.as_deref() == Some(breaker.breaker_id.as_str()) {
                continue;
            }
            let overlapping = overlapping_footprint(touched_paths, &breaker.fenced_footprint);
            if !overlapping.is_empty() {
                bail!(
                    "submission fenced by active release breaker {} (culprit {}): overlapping paths {:?}; pass --fixes-breaker {}",
                    breaker.breaker_id,
                    breaker.culprit_sha,
                    overlapping,
                    breaker.breaker_id
                );
            }
        }

        // Auto-supersede any prior queued submission for the same (repo, task_id, branch).
        let prior_queued: Option<String> = match &req.task_id {
            Some(task_id) => tx
                .query_row(
                    "SELECT submission_id FROM submissions
                      WHERE repo = ?1 AND task_id = ?2 AND branch = ?3 AND state = 'queued'
                      ORDER BY created_ms DESC LIMIT 1",
                    params![&req.repo, task_id, &req.branch],
                    |row| row.get(0),
                )
                .optional()?,
            None => tx
                .query_row(
                    "SELECT submission_id FROM submissions
                      WHERE repo = ?1 AND task_id IS NULL AND branch = ?2 AND state = 'queued'
                      ORDER BY created_ms DESC LIMIT 1",
                    params![&req.repo, &req.branch],
                    |row| row.get(0),
                )
                .optional()?,
        };

        if let Some(prior_id) = &prior_queued {
            tx.execute(
                "UPDATE submissions
                    SET state = 'superseded', reason = ?1, updated_ms = ?2
                  WHERE submission_id = ?3",
                params![
                    format!("superseded by {}", req.submission_id),
                    ts as i64,
                    prior_id
                ],
            )?;
            record_sm_transition(
                &tx,
                SmEdge {
                    machine_id: MACHINE_PLANE1,
                    unit_id: prior_id,
                    from_stage: Some(Plane1State::Queued.as_str()),
                    to_stage: Plane1State::Superseded.as_str(),
                    attempt_id: None,
                    ts_ms: ts,
                    terminal: true,
                },
            )?;
            push_outbox_event(
                &tx,
                &req.repo,
                "submission.superseded",
                &json!({
                    "submission_id": prior_id,
                    "superseded_by": req.submission_id,
                    "branch": req.branch,
                    "task_id": req.task_id,
                }),
                ts,
                false,
            )?;
        }

        tx.execute(
            "INSERT INTO submissions (
                submission_id, repo, state, supersedes_id, repair_of_id, fixes_breaker_id,
                task_id, branch, worktree_path, base_sha, head_sha, pin_ref, terminal_sha,
                wave_id, deploy_state, intent_json, reason, created_ms, updated_ms
             ) VALUES (
                ?1, ?2, 'queued', ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, NULL,
                NULL, ?12, ?13, '', ?14, ?14
             )",
            params![
                &req.submission_id,
                &req.repo,
                &prior_queued,
                &req.repair_of_id,
                &req.fixes_breaker_id,
                &req.task_id,
                &req.branch,
                &req.worktree_path,
                &req.base_sha,
                &req.head_sha,
                &req.pin_ref,
                &req.deploy_state,
                &req.intent_json,
                ts as i64,
            ],
        )?;
        record_sm_transition(
            &tx,
            SmEdge {
                machine_id: MACHINE_PLANE1,
                unit_id: &req.submission_id,
                from_stage: None,
                to_stage: Plane1State::Queued.as_str(),
                attempt_id: None,
                ts_ms: ts,
                terminal: false,
            },
        )?;

        // Bind any matching active lease to this submission diff_id.
        if let Some(wt) = &req.worktree_path {
            tx.execute(
                "UPDATE leases
                    SET diff_id = ?1, cancelled = 0, updated_ms = ?2
                  WHERE repo = ?3 AND worktree_path = ?4 AND state != 'reaped'",
                params![&req.submission_id, ts as i64, &req.repo, wt],
            )?;
        }

        let seq = push_outbox_event(
            &tx,
            &req.repo,
            "submission.queued",
            &json!({
                "submission_id": req.submission_id,
                "supersedes_id": prior_queued,
                "fixes_breaker_id": req.fixes_breaker_id,
                "task_id": req.task_id,
                "branch": req.branch,
                "base_sha": req.base_sha,
                "head_sha": req.head_sha,
                "pin_ref": req.pin_ref,
            }),
            ts,
            false,
        )?;

        let row = tx.query_row(
            &format!("SELECT {SUBMISSION_COLS} FROM submissions WHERE submission_id = ?1"),
            params![&req.submission_id],
            parse_submission,
        )?;
        tx.commit()?;
        Ok((row, prior_queued, seq))
    }

    pub fn transition_submission(
        &self,
        submission_id: &str,
        next: Plane1State,
        reason: &str,
        terminal_sha: Option<&str>,
        deploy_state: Option<&str>,
    ) -> Result<(SubmissionRow, u64)> {
        let ts = now_ms();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current = tx
            .query_row(
                &format!("SELECT {SUBMISSION_COLS} FROM submissions WHERE submission_id = ?1"),
                params![submission_id],
                parse_submission,
            )
            .optional()?
            .with_context(|| format!("unknown submission {submission_id}"))?;
        ensure!(
            current.state.can_transition_to(next),
            "invalid submission transition {} -> {}",
            current.state.as_str(),
            next.as_str()
        );
        let new_terminal = terminal_sha.or(current.terminal_sha.as_deref());
        let new_deploy = deploy_state.or(current.deploy_state.as_deref());
        tx.execute(
            "UPDATE submissions
                SET state = ?1, reason = ?2, terminal_sha = ?3, deploy_state = ?4, updated_ms = ?5
              WHERE submission_id = ?6",
            params![
                next.as_str(),
                reason,
                new_terminal,
                new_deploy,
                ts as i64,
                submission_id
            ],
        )?;
        record_sm_transition(
            &tx,
            SmEdge {
                machine_id: MACHINE_PLANE1,
                unit_id: submission_id,
                from_stage: Some(current.state.as_str()),
                to_stage: next.as_str(),
                attempt_id: None,
                ts_ms: ts,
                terminal: next.is_terminal(),
            },
        )?;

        if next == Plane1State::Cancelled {
            // Cancelled submissions NEVER auto-reap worktrees: mark linked leases cancelled.
            tx.execute(
                "UPDATE leases
                    SET cancelled = 1, updated_ms = ?1
                  WHERE diff_id = ?2 OR (?3 IS NOT NULL AND repo = ?4 AND worktree_path = ?3)",
                params![
                    ts as i64,
                    submission_id,
                    &current.worktree_path,
                    &current.repo
                ],
            )?;
        } else if next == Plane1State::Landed {
            if let Some(t_sha) = new_terminal.or(Some(current.head_sha.as_str())) {
                tx.execute(
                    "UPDATE leases
                        SET terminal_sha = ?1, updated_ms = ?2
                      WHERE diff_id = ?3 OR (?4 IS NOT NULL AND repo = ?5 AND worktree_path = ?4)",
                    params![
                        t_sha,
                        ts as i64,
                        submission_id,
                        &current.worktree_path,
                        &current.repo
                    ],
                )?;
            }
        }

        let seq = push_outbox_event(
            &tx,
            &current.repo,
            &format!("submission.{}", next.as_str()),
            &json!({
                "submission_id": submission_id,
                "from": current.state.as_str(),
                "to": next.as_str(),
                "terminal_sha": new_terminal,
                "deploy_state": new_deploy,
                "reason": reason,
            }),
            ts,
            false,
        )?;
        let updated = tx.query_row(
            &format!("SELECT {SUBMISSION_COLS} FROM submissions WHERE submission_id = ?1"),
            params![submission_id],
            parse_submission,
        )?;
        tx.commit()?;
        Ok((updated, seq))
    }

    pub fn set_repo_paused(
        &self,
        repo: &str,
        paused: bool,
        reason: Option<&str>,
    ) -> Result<(RepoControlRow, u64)> {
        let ts = now_ms();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let pause_reason = if paused { reason } else { None };
        tx.execute(
            "INSERT INTO repo_controls (repo, paused, pause_reason, updated_ms)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(repo) DO UPDATE SET
                 paused = excluded.paused,
                 pause_reason = excluded.pause_reason,
                 updated_ms = excluded.updated_ms",
            params![repo, i32::from(paused), pause_reason, ts as i64],
        )?;
        let kind = if paused {
            "queue.paused"
        } else {
            "queue.resumed"
        };
        let seq = push_outbox_event(
            &tx,
            repo,
            kind,
            &json!({
                "repo": repo,
                "paused": paused,
                "reason": pause_reason,
            }),
            ts,
            false,
        )?;
        tx.commit()?;
        Ok((
            RepoControlRow {
                repo: repo.to_owned(),
                paused,
                pause_reason: pause_reason.map(str::to_owned),
                updated_ms: ts,
            },
            seq,
        ))
    }

    pub fn trip_breaker(
        &self,
        breaker_id: &str,
        repo: &str,
        culprit_sha: &str,
        fenced_footprint: &[String],
        reason: &str,
    ) -> Result<(BreakerRow, u64)> {
        ensure!(
            !fenced_footprint.is_empty(),
            "release breaker requires at least one fenced footprint path"
        );
        let ts = now_ms();
        let fp_json = serde_json::to_string(fenced_footprint)?;
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO release_breakers (
                breaker_id, repo, culprit_sha, fenced_footprint_json, active,
                cleared_by_sha, reason, created_ms, cleared_ms
             ) VALUES (?1, ?2, ?3, ?4, 1, NULL, ?5, ?6, NULL)",
            params![breaker_id, repo, culprit_sha, fp_json, reason, ts as i64],
        )?;
        let seq = push_outbox_event(
            &tx,
            repo,
            "breaker.tripped",
            &json!({
                "breaker_id": breaker_id,
                "repo": repo,
                "culprit_sha": culprit_sha,
                "fenced_footprint": fenced_footprint,
                "reason": reason,
            }),
            ts,
            false,
        )?;
        let row = tx.query_row(
            &format!("SELECT {BREAKER_COLS} FROM release_breakers WHERE breaker_id = ?1"),
            params![breaker_id],
            parse_breaker,
        )?;
        tx.commit()?;
        Ok((row, seq))
    }

    pub fn create_wave(
        &self,
        wave_id: &str,
        repo: &str,
        base_sha: &str,
        state: &str,
        submission_ids: &[String],
    ) -> Result<WaveRow> {
        let ts = now_ms();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO waves (wave_id, repo, base_sha, head_sha, state, created_ms, updated_ms)
             VALUES (?1, ?2, ?3, NULL, ?4, ?5, ?5)",
            params![wave_id, repo, base_sha, state, ts as i64],
        )?;
        for sub_id in submission_ids {
            tx.execute(
                "UPDATE submissions SET wave_id = ?1, updated_ms = ?2 WHERE submission_id = ?3",
                params![wave_id, ts as i64, sub_id],
            )?;
            tx.execute(
                "UPDATE leases SET wave_id = ?1, updated_ms = ?2 WHERE diff_id = ?3",
                params![wave_id, ts as i64, sub_id],
            )?;
        }
        let row = tx.query_row(
            &format!("SELECT {WAVE_COLS} FROM waves WHERE wave_id = ?1"),
            params![wave_id],
            parse_wave,
        )?;
        tx.commit()?;
        Ok(row)
    }

    pub fn update_wave(
        &self,
        wave_id: &str,
        state: &str,
        head_sha: Option<&str>,
    ) -> Result<WaveRow> {
        let ts = now_ms();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE waves
                SET state = ?1, head_sha = COALESCE(?2, head_sha), updated_ms = ?3
              WHERE wave_id = ?4",
            params![state, head_sha, ts as i64, wave_id],
        )?;
        let row = tx.query_row(
            &format!("SELECT {WAVE_COLS} FROM waves WHERE wave_id = ?1"),
            params![wave_id],
            parse_wave,
        )?;
        tx.commit()?;
        Ok(row)
    }

    pub fn record_publishing_intent(&self, intent: &WavePublishIntent) -> Result<()> {
        let ts = now_ms();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT OR REPLACE INTO wave_publish_intents (
                wave_id, repo, base_sha, candidate_sha, tree_sha, policy_sha256, job_id, created_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                &intent.wave_id,
                &intent.repo,
                &intent.base_sha,
                &intent.candidate_sha,
                &intent.tree_sha,
                &intent.policy_sha256,
                intent.job_id.map(|v| v as i64),
                intent.created_ms as i64,
            ],
        )?;
        tx.execute(
            "UPDATE waves
                SET state = 'publishing', head_sha = ?1, updated_ms = ?2
              WHERE wave_id = ?3",
            params![&intent.candidate_sha, ts as i64, &intent.wave_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn clear_publishing_intent(&self, wave_id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM wave_publish_intents WHERE wave_id = ?1",
            params![wave_id],
        )?;
        Ok(())
    }

    pub fn update_release_summary(&self, release_id: &str, summary_json: &str) -> Result<()> {
        let ts = now_ms();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE releases
                SET plane2_stage_summary_json = ?1, updated_ms = ?2
              WHERE release_id = ?3",
            params![summary_json, ts as i64, release_id],
        )?;
        Ok(())
    }

    pub fn create_release(
        &self,
        release_id: &str,
        repo: &str,
        target_sha: &str,
        deployed_from_sha: Option<&str>,
        coalesced_diff_count: u64,
        runner_binary_sha256: Option<&str>,
    ) -> Result<(ReleaseRow, u64)> {
        let ts = now_ms();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO releases (
                release_id, repo, target_sha, deployed_from_sha, stage,
                coalesced_diff_count, runner_binary_sha256, plane2_stage_summary_json,
                comparison_blob_sha256, started_ms, activated_ms, auto_reverted, updated_ms
             ) VALUES (?1, ?2, ?3, ?4, 'coalescing', ?5, ?6, '{}', NULL, ?7, NULL, 0, ?7)",
            params![
                release_id,
                repo,
                target_sha,
                deployed_from_sha,
                coalesced_diff_count as i64,
                runner_binary_sha256,
                ts as i64,
            ],
        )?;
        record_sm_transition(
            &tx,
            SmEdge {
                machine_id: MACHINE_PLANE2,
                unit_id: release_id,
                from_stage: None,
                to_stage: Plane2State::Coalescing.as_str(),
                attempt_id: None,
                ts_ms: ts,
                terminal: false,
            },
        )?;
        let seq = push_outbox_event(
            &tx,
            repo,
            "release.coalescing",
            &json!({
                "release_id": release_id,
                "target_sha": target_sha,
                "deployed_from_sha": deployed_from_sha,
                "coalesced_diff_count": coalesced_diff_count,
            }),
            ts,
            false,
        )?;
        let row = tx.query_row(
            &format!("SELECT {RELEASE_COLS} FROM releases WHERE release_id = ?1"),
            params![release_id],
            parse_release,
        )?;
        tx.commit()?;
        Ok((row, seq))
    }

    pub fn transition_release(
        &self,
        release_id: &str,
        next: Plane2State,
        auto_reverted: bool,
        clears_submission_ids: &[String],
    ) -> Result<(ReleaseRow, Vec<String>, u64)> {
        let ts = now_ms();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current = tx
            .query_row(
                &format!("SELECT {RELEASE_COLS} FROM releases WHERE release_id = ?1"),
                params![release_id],
                parse_release,
            )
            .optional()?
            .with_context(|| format!("unknown release {release_id}"))?;
        ensure!(
            current.stage.can_transition_to(next),
            "invalid release transition {} -> {}",
            current.stage.as_str(),
            next.as_str()
        );
        let activated_ms: Option<i64> = if next == Plane2State::Live {
            Some(ts as i64)
        } else {
            current.activated_ms.map(|v| v as i64)
        };
        let reverted_flag = i32::from(auto_reverted || current.auto_reverted);
        tx.execute(
            "UPDATE releases
                SET stage = ?1, activated_ms = ?2, auto_reverted = ?3, updated_ms = ?4
              WHERE release_id = ?5",
            params![
                next.as_str(),
                activated_ms,
                reverted_flag,
                ts as i64,
                release_id
            ],
        )?;
        record_sm_transition(
            &tx,
            SmEdge {
                machine_id: MACHINE_PLANE2,
                unit_id: release_id,
                from_stage: Some(current.stage.as_str()),
                to_stage: next.as_str(),
                attempt_id: None,
                ts_ms: ts,
                terminal: next.is_terminal(),
            },
        )?;

        // Breakers are cleared ONLY when the release carrying a --fixes-breaker submission reaches Live!
        let mut cleared_breakers = Vec::new();
        if next == Plane2State::Live {
            for sub_id in clears_submission_ids {
                tx.execute(
                    "UPDATE submissions SET deploy_state = 'live', updated_ms = ?1 WHERE submission_id = ?2",
                    params![ts as i64, sub_id],
                )?;
                let fix_breaker: Option<String> = tx
                    .query_row(
                        "SELECT fixes_breaker_id FROM submissions WHERE submission_id = ?1",
                        params![sub_id],
                        |r| r.get(0),
                    )
                    .optional()?
                    .flatten();
                if let Some(breaker_id) = fix_breaker {
                    let changed = tx.execute(
                        "UPDATE release_breakers
                            SET active = 0, cleared_by_sha = ?1, cleared_ms = ?2
                          WHERE breaker_id = ?3 AND repo = ?4 AND active = 1",
                        params![&current.target_sha, ts as i64, &breaker_id, &current.repo],
                    )?;
                    if changed > 0 {
                        cleared_breakers.push(breaker_id.clone());
                        push_outbox_event(
                            &tx,
                            &current.repo,
                            "breaker.cleared",
                            &json!({
                                "breaker_id": breaker_id,
                                "cleared_by_sha": current.target_sha,
                                "release_id": release_id,
                            }),
                            ts,
                            false,
                        )?;
                    }
                }
            }
        } else if next == Plane2State::Reverted {
            for sub_id in clears_submission_ids {
                tx.execute(
                    "UPDATE submissions SET deploy_state = 'reverted', updated_ms = ?1 WHERE submission_id = ?2",
                    params![ts as i64, sub_id],
                )?;
            }
        } else if next == Plane2State::Failed {
            for sub_id in clears_submission_ids {
                tx.execute(
                    "UPDATE submissions SET deploy_state = 'failed', updated_ms = ?1 WHERE submission_id = ?2",
                    params![ts as i64, sub_id],
                )?;
            }
        }

        let seq = push_outbox_event(
            &tx,
            &current.repo,
            &format!("release.{}", next.as_str()),
            &json!({
                "release_id": release_id,
                "target_sha": current.target_sha,
                "from": current.stage.as_str(),
                "to": next.as_str(),
                "auto_reverted": auto_reverted,
                "cleared_breakers": cleared_breakers,
            }),
            ts,
            false,
        )?;
        let updated = tx.query_row(
            &format!("SELECT {RELEASE_COLS} FROM releases WHERE release_id = ?1"),
            params![release_id],
            parse_release,
        )?;
        tx.commit()?;
        Ok((updated, cleared_breakers, seq))
    }

    pub fn create_lease(&self, req: NewLease) -> Result<(LeaseRow, u64)> {
        let ts = now_ms();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO leases (
                lease_id, repo, slug, worktree_path, target_dir, task_id,
                diff_id, wave_id, terminal_sha, cancelled, state, created_ms, released_ms, updated_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, NULL, NULL, 0, 'active', ?7, NULL, ?7)",
            params![
                &req.lease_id,
                &req.repo,
                &req.slug,
                &req.worktree_path,
                &req.target_dir,
                &req.task_id,
                ts as i64,
            ],
        )?;
        record_sm_transition(
            &tx,
            SmEdge {
                machine_id: MACHINE_LEASE,
                unit_id: &req.lease_id,
                from_stage: None,
                to_stage: LeaseState::Active.as_str(),
                attempt_id: None,
                ts_ms: ts,
                terminal: false,
            },
        )?;
        let seq = push_outbox_event(
            &tx,
            &req.repo,
            "lease.created",
            &json!({
                "lease_id": req.lease_id,
                "slug": req.slug,
                "worktree_path": req.worktree_path,
                "target_dir": req.target_dir,
                "task_id": req.task_id,
            }),
            ts,
            false,
        )?;
        let row = tx.query_row(
            &format!("SELECT {LEASE_COLS} FROM leases WHERE lease_id = ?1"),
            params![&req.lease_id],
            parse_lease,
        )?;
        tx.commit()?;
        Ok((row, seq))
    }

    pub fn transition_lease(&self, lease_id: &str, next: LeaseState) -> Result<(LeaseRow, u64)> {
        let ts = now_ms();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current = tx
            .query_row(
                &format!("SELECT {LEASE_COLS} FROM leases WHERE lease_id = ?1"),
                params![lease_id],
                parse_lease,
            )
            .optional()?
            .with_context(|| format!("unknown lease {lease_id}"))?;
        if current.state == next {
            let seq = tx.query_row("SELECT COALESCE(MAX(seq), 0) FROM events_outbox", [], |r| {
                r.get::<_, i64>(0)
            })? as u64;
            tx.commit()?;
            return Ok((current, seq));
        }
        ensure!(
            current.state.can_transition_to(next),
            "invalid lease transition {} -> {}",
            current.state.as_str(),
            next.as_str()
        );
        let released: Option<i64> = if next == LeaseState::Reaped {
            Some(ts as i64)
        } else {
            current.released_ms.map(|v| v as i64)
        };
        tx.execute(
            "UPDATE leases SET state = ?1, released_ms = ?2, updated_ms = ?3 WHERE lease_id = ?4",
            params![next.as_str(), released, ts as i64, lease_id],
        )?;
        record_sm_transition(
            &tx,
            SmEdge {
                machine_id: MACHINE_LEASE,
                unit_id: lease_id,
                from_stage: Some(current.state.as_str()),
                to_stage: next.as_str(),
                attempt_id: None,
                ts_ms: ts,
                terminal: next.is_terminal(),
            },
        )?;
        let seq = push_outbox_event(
            &tx,
            &current.repo,
            &format!("lease.{}", next.as_str()),
            &json!({
                "lease_id": lease_id,
                "slug": current.slug,
                "from": current.state.as_str(),
                "to": next.as_str(),
            }),
            ts,
            false,
        )?;
        let updated = tx.query_row(
            &format!("SELECT {LEASE_COLS} FROM leases WHERE lease_id = ?1"),
            params![lease_id],
            parse_lease,
        )?;
        tx.commit()?;
        Ok((updated, seq))
    }

    pub fn bind_lease_terminal_sha(&self, lease_id: &str, terminal_sha: &str) -> Result<()> {
        let ts = now_ms();
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE leases SET terminal_sha = ?1, updated_ms = ?2 WHERE lease_id = ?3",
            params![terminal_sha, ts as i64, lease_id],
        )?;
        Ok(())
    }

    pub fn find_submission_for_sha(
        &self,
        repo: &str,
        git_sha: &str,
    ) -> Result<Option<(String, Option<String>)>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT submission_id, wave_id
               FROM submissions
              WHERE repo = ?1
                AND (terminal_sha = ?2 OR head_sha = ?2)
              ORDER BY CASE WHEN terminal_sha = ?2 THEN 0 ELSE 1 END,
                       updated_ms DESC,
                       submission_id DESC
              LIMIT 1",
            params![repo, git_sha],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn insert_stage_span(&self, span: &StageSpanInput) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO delivery_stage_spans (
                span_id, job_id, repo, diff_id, wave_id, release_id, plane, stage, unit,
                started_ms, ended_ms, wall_ms, cpu_user_ms, cpu_sys_ms, peak_rss_bytes,
                io_bytes, cache_hits, cache_misses, work_units_json, replay_token
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                ?17, ?18, ?19, ?20
             )",
            params![
                &span.span_id,
                span.job_id.map(|v| v as i64),
                &span.repo,
                &span.diff_id,
                &span.wave_id,
                &span.release_id,
                &span.plane,
                &span.stage,
                &span.unit,
                span.started_ms as i64,
                span.ended_ms.map(|v| v as i64),
                span.wall_ms as i64,
                span.cpu_user_ms.map(|v| v as i64),
                span.cpu_sys_ms.map(|v| v as i64),
                span.peak_rss_bytes.map(|v| v as i64),
                span.io_bytes.map(|v| v as i64),
                span.cache_hits.map(|v| v as i64),
                span.cache_misses.map(|v| v as i64),
                &span.work_units_json,
                &span.replay_token,
            ],
        )?;
        Ok(())
    }

    pub fn index_receipt(&self, rec: &ReceiptIndexInput) -> Result<u64> {
        let ts = now_ms();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT OR REPLACE INTO receipts_index (
                receipt_sha256, diff_id, repo, git_sha, tree_sha, prior_sha, job_id, run_id,
                attempt, mode, verdict, runner_binary_sha256, verification_policy_sha256,
                author_provenance_json, integrator_provenance_json, provenance_status,
                issued_ms, verified_ms, verdict_blob_sha256, plane1_stage_summary_json, work_units_json
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                ?17, ?18, ?19, ?20, ?21
             )",
            params![
                &rec.receipt_sha256,
                &rec.diff_id,
                &rec.repo,
                &rec.git_sha,
                &rec.tree_sha,
                &rec.prior_sha,
                rec.job_id as i64,
                rec.run_id as i64,
                rec.attempt as i64,
                &rec.mode,
                &rec.verdict,
                &rec.runner_binary_sha256,
                &rec.verification_policy_sha256,
                &rec.author_provenance_json,
                &rec.integrator_provenance_json,
                &rec.provenance_status,
                rec.issued_ms as i64,
                rec.verified_ms.map(|v| v as i64),
                &rec.verdict_blob_sha256,
                &rec.plane1_stage_summary_json,
                &rec.work_units_json,
            ],
        )?;
        let seq = push_outbox_event(
            &tx,
            &rec.repo,
            "receipt.issued",
            &json!({
                "receipt_sha256": rec.receipt_sha256,
                "job_id": rec.job_id,
                "git_sha": rec.git_sha,
                "verdict": rec.verdict,
                "mode": rec.mode,
            }),
            ts,
            false,
        )?;
        tx.commit()?;
        Ok(seq)
    }

    pub fn ack_events_up_to(&self, max_seq: u64) -> Result<usize> {
        let conn = self.conn.lock().unwrap();
        let n = conn.execute(
            "UPDATE events_outbox SET acked = 1 WHERE seq <= ?1 AND acked = 0",
            params![max_seq as i64],
        )?;
        Ok(n)
    }

    pub fn insert_break_glass_challenge(&self, row: &BreakGlassChallengeRow) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO break_glass_challenges (
                challenge_id, challenge_b64url, repo, sha, reason, ttl_secs,
                rp_id, issued_at, expires_at, consumed_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL)",
            params![
                &row.challenge_id,
                &row.challenge_b64url,
                &row.repo,
                &row.sha,
                &row.reason,
                row.ttl_secs as i64,
                &row.rp_id,
                row.issued_at as i64,
                row.expires_at as i64,
            ],
        )?;
        Ok(())
    }

    pub fn get_break_glass_challenge(
        &self,
        challenge_id: &str,
    ) -> Result<Option<BreakGlassChallengeRow>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            &format!(
                "SELECT {BG_CHALLENGE_COLS} FROM break_glass_challenges WHERE challenge_id = ?1"
            ),
            params![challenge_id],
            parse_bg_challenge,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn get_passkey_sign_count(&self, credential_id: &str) -> Result<u32> {
        let conn = self.conn.lock().unwrap();
        let count: Option<i64> = conn
            .query_row(
                "SELECT sign_count FROM passkey_sign_counts WHERE credential_id = ?1",
                params![credential_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(count.unwrap_or(0) as u32)
    }

    /// Atomically consume a single-use WebAuthn challenge and update the credential sign counter.
    /// Fails closed if already consumed, expired, or sign counter regressed.
    pub fn consume_break_glass_challenge(
        &self,
        challenge_id: &str,
        credential_id: &str,
        new_sign_count: u32,
        now_secs: u64,
    ) -> Result<BreakGlassChallengeRow> {
        let ts_ms = now_ms();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row = tx
            .query_row(
                &format!(
                    "SELECT {BG_CHALLENGE_COLS} FROM break_glass_challenges WHERE challenge_id = ?1"
                ),
                params![challenge_id],
                parse_bg_challenge,
            )
            .optional()?
            .with_context(|| format!("unknown break-glass challenge {challenge_id}"))?;
        ensure!(
            row.consumed_at.is_none(),
            "break-glass challenge {challenge_id} has already been consumed"
        );
        ensure!(
            now_secs < row.expires_at,
            "break-glass challenge {challenge_id} has expired"
        );
        let prev_count: u32 = tx
            .query_row(
                "SELECT sign_count FROM passkey_sign_counts WHERE credential_id = ?1",
                params![credential_id],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .unwrap_or(0) as u32;
        if prev_count > 0 || new_sign_count > 0 {
            ensure!(
                new_sign_count > prev_count,
                "WebAuthn sign counter did not advance ({new_sign_count} <= {prev_count})"
            );
            tx.execute(
                "INSERT INTO passkey_sign_counts (credential_id, sign_count, updated_ms)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(credential_id) DO UPDATE SET
                     sign_count = excluded.sign_count,
                     updated_ms = excluded.updated_ms",
                params![credential_id, new_sign_count as i64, ts_ms as i64],
            )?;
        }
        let updated = tx.execute(
            "UPDATE break_glass_challenges
                SET consumed_at = ?1
              WHERE challenge_id = ?2 AND consumed_at IS NULL",
            params![now_secs as i64, challenge_id],
        )?;
        ensure!(
            updated == 1,
            "break-glass challenge {challenge_id} was concurrently consumed"
        );
        tx.commit()?;
        Ok(BreakGlassChallengeRow {
            consumed_at: Some(now_secs),
            ..row
        })
    }

    pub fn record_break_glass_exception(
        &self,
        receipt: &crate::receipt::BreakGlassReceipt,
    ) -> Result<(BreakGlassExceptionRow, u64)> {
        let ts_ms = now_ms();
        let receipt_json = serde_json::to_string(receipt)?;
        let receipt_sha256 = digest(receipt_json.as_bytes());
        let p = &receipt.payload;
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO break_glass_exceptions (
                exception_id, repo, git_ref, sha, reason, auth_method, auth_subject,
                issued_at, expires_at, receipt_json, receipt_sha256
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                &p.exception_id,
                &p.repo,
                &p.git_ref,
                &p.sha,
                &p.reason,
                &p.auth_method,
                &p.auth_subject,
                p.issued_at as i64,
                p.expires_at as i64,
                &receipt_json,
                &receipt_sha256,
            ],
        )?;
        let seq = push_outbox_event(
            &tx,
            &p.repo,
            "break_glass_executed",
            &json!({
                "exception_id": p.exception_id,
                "kind": p.kind,
                "repo": p.repo,
                "git_ref": p.git_ref,
                "sha": p.sha,
                "reason": p.reason,
                "auth_method": p.auth_method,
                "auth_subject": p.auth_subject,
                "issued_at": p.issued_at,
                "expires_at": p.expires_at,
                "receipt_sha256": receipt_sha256,
            }),
            ts_ms,
            false,
        )?;
        let row = tx.query_row(
            &format!(
                "SELECT {BG_EXCEPTION_COLS} FROM break_glass_exceptions WHERE exception_id = ?1"
            ),
            params![&p.exception_id],
            parse_bg_exception,
        )?;
        tx.commit()?;
        Ok((row, seq))
    }

    pub fn list_break_glass_exceptions(
        &self,
        repo: Option<&str>,
        sha: Option<&str>,
        active_at_secs: Option<u64>,
    ) -> Result<Vec<BreakGlassExceptionRow>> {
        self.open_readonly()?
            .list_break_glass_exceptions(repo, sha, active_at_secs)
    }

    /// Lawful `ring_30d` pruning: ONLY prunes ephemeral `delivery_stage_spans`,
    /// exited `sm_transitions` older than 30 days, and acked `events_outbox` older than 30 days.
    /// NEVER deletes submissions, waves, leases, releases, breakers, receipts, or active transitions.
    pub fn prune_ring_30d(&self, current_ms: u64) -> Result<PruneRingReport> {
        let cutoff_ms = current_ms.saturating_sub(RING_30D_MS);
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let deleted_spans = tx.execute(
            "DELETE FROM delivery_stage_spans WHERE COALESCE(ended_ms, started_ms) < ?1",
            params![cutoff_ms as i64],
        )?;
        let deleted_transitions = tx.execute(
            "DELETE FROM sm_transitions WHERE exited_at_ms IS NOT NULL AND exited_at_ms < ?1",
            params![cutoff_ms as i64],
        )?;
        let deleted_outbox = tx.execute(
            "DELETE FROM events_outbox WHERE acked = 1 AND occurred_ms < ?1",
            params![cutoff_ms as i64],
        )?;
        tx.commit()?;
        Ok(PruneRingReport {
            cutoff_ms,
            deleted_spans,
            deleted_transitions,
            deleted_outbox,
        })
    }
}

pub fn overlapping_footprint(touched: &[String], fenced: &[String]) -> Vec<String> {
    let mut hits = Vec::new();
    for path in touched {
        let norm = path.trim_start_matches("./");
        for rule in fenced {
            let rule_norm = rule.trim_start_matches("./");
            if rule_norm == "*"
                || norm == rule_norm
                || (rule_norm.ends_with('/') && norm.starts_with(rule_norm))
                || norm
                    .strip_prefix(rule_norm)
                    .is_some_and(|rest| rest.starts_with('/'))
            {
                hits.push(norm.to_owned());
                break;
            }
        }
    }
    hits
}

pub fn make_id(prefix: &str, seed: &[u8]) -> String {
    let h = digest(seed);
    format!("{prefix}_{}", &h[..16])
}
