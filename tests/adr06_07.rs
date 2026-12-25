use local_ci::config::{ArtifactSpec, DeployRules, PublishConfig, Registry, Repo, TrustMode, MAIN};
use local_ci::engine::Engine;
use local_ci::land::{
    self, advance_release, mark_landed, LandCancelArgs, LandSubmitArgs, ReleaseAdvance,
};
use local_ci::store::{
    contract_sha256_v1, export_contract, LeaseState, Plane1State, Plane2State, ReceiptIndexInput,
    StageSpanInput, Store, StoreReadOnly, MACHINE_PLANE1, MACHINE_PLANE2, RING_30D_MS,
};
use local_ci::wt::{self, WtGcArgs, WtNewArgs};
use ring::signature::Ed25519KeyPair;
use rusqlite::{params, Connection};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

struct TempDir(tempfile::TempDir);

impl TempDir {
    fn new() -> std::io::Result<Self> {
        Ok(Self(tempfile::TempDir::new()?))
    }

    fn path(&self) -> &Path {
        self.0.path()
    }
}

fn make_tree_writable(root: &Path) {
    let Ok(meta) = fs::symlink_metadata(root) else {
        return;
    };
    if !meta.file_type().is_dir() {
        return;
    }
    let mode = meta.permissions().mode();
    if mode & 0o700 != 0o700 {
        let _ = fs::set_permissions(root, fs::Permissions::from_mode(mode | 0o700));
    }
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if let Ok(cm) = fs::symlink_metadata(&path) {
                if cm.file_type().is_dir() {
                    make_tree_writable(&path);
                }
            }
        }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        make_tree_writable(self.0.path());
    }
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("/usr/bin/git")
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .expect("git invocation");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn init_repo(dir: &Path) -> String {
    fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-b", "main"]);
    fs::write(dir.join("README.md"), "init\n").unwrap();
    git(dir, &["add", "."]);
    git(dir, &["commit", "-m", "init"]);
    git(dir, &["rev-parse", "HEAD"])
}

fn make_registry(name: &str, repo_path: PathBuf, plane2: bool) -> Registry {
    let mut repos = BTreeMap::new();
    repos.insert(
        name.to_owned(),
        Repo {
            workflow: None,
            path: repo_path,
            github: None,
            check: vec!["/usr/bin/true".into()],
            review: vec![],
            steps: vec![],
            review_steps: vec![],
            max_bytes: None,
            pnpm: false,
            incremental: false,
            network_fetch: None,
            verification: None,
            env: BTreeMap::new(),
            artifacts: if plane2 {
                Some(ArtifactSpec {
                    binary: "app".into(),
                    web_archive: "web.tar".into(),
                    binary_build: vec![],
                    binary_output: None,
                    version_prefix: None,
                    web_build: vec![],
                    web_dist: "web/dist".into(),
                    deploy_state: None,
                    rules: DeployRules::default(),
                })
            } else {
                None
            },
            publish: None,
            on_worktree_create: vec![],
            on_landed: vec![],
            on_deployed: vec![],
            merge: None,
            integrator_cmd: vec![],
            repair_cmd: vec![],
            alert_cmd: vec![],
        },
    );
    Registry {
        source_root: None,
        owner_user: None,
        builder_user: None,
        integrator_cmd: vec![],
        repair_cmd: vec![],
        alert_cmd: vec![],
        repos,
    }
}

fn expected_sibling_views() -> Vec<(&'static str, Vec<&'static str>)> {
    vec![
        (
            "v1_delivery_stage_span",
            vec![
                "span_id",
                "repository",
                "diff_id",
                "wave_id",
                "release_id",
                "machine_id",
                "stage_id",
                "started_ms",
                "ended_ms",
                "wall_ms",
                "cpu_user_ms",
                "cpu_sys_ms",
                "peak_rss_bytes",
                "io_bytes",
                "cache_hits",
                "cache_misses",
                "work_units_json",
                "replay_token",
            ],
        ),
        (
            "v1_ci_sm_transition",
            vec![
                "machine_id",
                "unit_id",
                "stage_id",
                "entered_at_ms",
                "exited_at_ms",
            ],
        ),
        (
            "v1_ci_sm_active_unit",
            vec!["machine_id", "unit_id", "stage_id", "entered_at_ms"],
        ),
        (
            "v1_ci_lease",
            vec![
                "lease_id",
                "repository",
                "diff_id",
                "wave_id",
                "created_ms",
                "released_ms",
            ],
        ),
        (
            "v1_ci_release",
            vec![
                "release_id",
                "repository",
                "target_sha",
                "deployed_from_sha",
                "status",
                "coalesced_diff_count",
                "runner_binary_sha256",
                "plane2_stage_summary_json",
                "comparison_blob_sha256",
                "started_ms",
                "activated_ms",
                "auto_reverted",
            ],
        ),
        (
            "v1_ci_receipt",
            vec![
                "receipt_sha256",
                "diff_id",
                "repository",
                "git_sha",
                "tree_sha",
                "prior_sha",
                "job_id",
                "run_id",
                "attempt",
                "mode",
                "verdict",
                "runner_binary_sha256",
                "verification_policy_sha256",
                "author_provenance_json",
                "integrator_provenance_json",
                "provenance_status",
                "issued_ms",
                "verified_ms",
                "verdict_blob_sha256",
                "plane1_stage_summary_json",
                "work_units_json",
            ],
        ),
    ]
}

fn assert_sibling_views_contract(conn: &Connection, schema: &str) {
    for (view_name, cols) in expected_sibling_views() {
        let expected_json = serde_json::to_string(&cols).unwrap();
        let ok: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_list(?1)
                  WHERE name = ?1 AND schema = ?2 AND type = 'view'
                    AND ?3 = (SELECT json_group_array(name ORDER BY cid) FROM pragma_table_xinfo(?1, ?2))",
                params![view_name, schema, expected_json],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            ok, 1,
            "sibling view {schema}.{view_name} failed exact column-order check"
        );
    }
}

#[test]
fn sqlite_wal_store_pragmas_mode_and_exact_sibling_views_contract() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("local-ci.db");
    let store = Store::open(&db_path).unwrap();

    // Mode 0600 enforced.
    let mode = fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    // Pragmas enforced on live DB.
    let check = Connection::open(&db_path).unwrap();
    let journal: String = check
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    assert_eq!(journal.to_lowercase(), "wal");

    // Exact LifeOS-Blood sibling_views.blood attachment & column-order verification.
    let reader = Connection::open_in_memory().unwrap();
    reader
        .execute(
            &format!("ATTACH DATABASE '{}' AS local_ci", db_path.display()),
            [],
        )
        .unwrap();
    assert_sibling_views_contract(&reader, "local_ci");

    // StoreReadOnly physically blocks writes (ADR-07 anti-amplification).
    let ro = store.open_readonly().unwrap();
    assert_eq!(ro.max_event_seq().unwrap(), 0);
    let ro_conn = Connection::open_with_flags(
        &db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .unwrap();
    ro_conn.execute_batch("PRAGMA query_only = ON;").unwrap();
    assert!(
        ro_conn
            .execute(
                "INSERT INTO events_outbox(repo, event_kind, payload_json, occurred_ms) VALUES ('a','b','{}',1)",
                [],
            )
            .is_err()
    );
}

#[test]
fn contract_export_matches_rust_enums_and_tla_zero_drift() {
    let dir = TempDir::new().unwrap();
    let exported = export_contract(dir.path()).unwrap();
    assert!(exported.ok);
    assert_eq!(exported.schema_version, 1);
    assert_eq!(exported.contract_sha256, contract_sha256_v1());

    // Standalone local-ci-views.v1.sql loads cleanly on an empty DB and passes sibling checks.
    let views_sql = fs::read_to_string(&exported.views_path).unwrap();
    let empty_db = Connection::open_in_memory().unwrap();
    empty_db.execute_batch(&views_sql).unwrap();
    assert_sibling_views_contract(&empty_db, "main");

    // Parse exported local-ci-machines.v1.json and cross-check against DeliveryPlanes.tla!
    let machines_json: Value =
        serde_json::from_str(&fs::read_to_string(&exported.machines_path).unwrap()).unwrap();
    assert_eq!(machines_json["schema_version"], 1);
    assert_eq!(machines_json["contract_sha256"], exported.contract_sha256);

    let tla_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("verification/local-ci/DeliveryPlanes.tla");
    let tla = fs::read_to_string(&tla_path).unwrap();

    fn extract_tla_set(src: &str, name: &str) -> BTreeSet<String> {
        let marker = format!("{name} == {{");
        let start = src
            .find(&marker)
            .unwrap_or_else(|| panic!("missing {marker} in DeliveryPlanes.tla"))
            + marker.len();
        let rest = &src[start..];
        let end = rest.find('}').expect("closing brace");
        let body = &rest[..end];
        let mut out = BTreeSet::new();
        for part in body.split('"').skip(1).step_by(2) {
            out.insert(part.to_owned());
        }
        out
    }

    let tla_p1 = extract_tla_set(&tla, "Plane1States");
    let tla_p2 = extract_tla_set(&tla, "Plane2States");
    let tla_lease = extract_tla_set(&tla, "LeaseStates");

    let rust_p1: BTreeSet<String> = Plane1State::ALL
        .iter()
        .map(|s| s.as_str().to_owned())
        .collect();
    let rust_p2: BTreeSet<String> = Plane2State::ALL
        .iter()
        .map(|s| s.as_str().to_owned())
        .collect();
    let rust_lease: BTreeSet<String> = LeaseState::ALL
        .iter()
        .map(|s| s.as_str().to_owned())
        .collect();

    assert_eq!(tla_p1, rust_p1, "Plane1State drift between Rust and TLA+");
    assert_eq!(tla_p2, rust_p2, "Plane2State drift between Rust and TLA+");
    assert_eq!(
        tla_lease, rust_lease,
        "LeaseState drift between Rust and TLA+"
    );

    let json_machines = machines_json["machines"].as_array().unwrap();
    let json_set = |id: &str| -> BTreeSet<String> {
        json_machines
            .iter()
            .find(|m| m["machine_id"] == id)
            .unwrap()["states"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(json_set("ci.plane1_landing"), rust_p1);
    assert_eq!(json_set("ci.plane2_release"), rust_p2);
    assert_eq!(json_set("ci.worktree_lease"), rust_lease);
}

#[test]
fn conveyor_belt_submit_pin_autosupersede_cancel_pause_resume() {
    let dir = TempDir::new().unwrap();
    let repo_dir = dir.path().join("demo");
    init_repo(&repo_dir);
    let db_path = dir.path().join("local-ci.db");
    let store = Store::open(&db_path).unwrap();
    let reg = make_registry("demo", repo_dir.clone(), false);

    // Create a feature branch and commit #1.
    git(&repo_dir, &["checkout", "-b", "feat-alpha"]);
    fs::write(repo_dir.join("a.txt"), "v1\n").unwrap();
    git(&repo_dir, &["add", "a.txt"]);
    git(&repo_dir, &["commit", "-m", "v1"]);
    let sha1 = git(&repo_dir, &["rev-parse", "HEAD"]);

    let sub1 = land::submit(
        &store,
        None,
        &reg,
        &LandSubmitArgs {
            repo: repo_dir.to_string_lossy().into_owned(),
            task: Some("task_1".into()),
            fixes_breaker: None,
            repair_of: None,
            intent_json: r#"{"summary":"v1"}"#.into(),
        },
    )
    .unwrap();
    let id1 = sub1["submission"]["submission_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(sub1["superseded_id"].is_null());
    // Pin ref exists under refs/local-ci/pins/<sha1>.
    assert_eq!(
        git(
            &repo_dir,
            &["rev-parse", &format!("refs/local-ci/pins/{sha1}")]
        ),
        sha1
    );

    // Commit #2 on same (task_1, branch) -> auto-supersedes sub1 atomically!
    fs::write(repo_dir.join("a.txt"), "v2\n").unwrap();
    git(&repo_dir, &["add", "a.txt"]);
    git(&repo_dir, &["commit", "-m", "v2"]);
    let sha2 = git(&repo_dir, &["rev-parse", "HEAD"]);

    let sub2 = land::submit(
        &store,
        None,
        &reg,
        &LandSubmitArgs {
            repo: repo_dir.to_string_lossy().into_owned(),
            task: Some("task_1".into()),
            fixes_breaker: None,
            repair_of: None,
            intent_json: r#"{"summary":"v2"}"#.into(),
        },
    )
    .unwrap();
    let id2 = sub2["submission"]["submission_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(sub2["superseded_id"].as_str(), Some(id1.as_str()));
    assert_eq!(
        git(
            &repo_dir,
            &["rev-parse", &format!("refs/local-ci/pins/{sha2}")]
        ),
        sha2
    );

    let ro = store.open_readonly().unwrap();
    assert_eq!(
        ro.get_submission(&id1).unwrap().unwrap().state,
        Plane1State::Superseded
    );
    assert_eq!(
        ro.get_submission(&id2).unwrap().unwrap().state,
        Plane1State::Queued
    );

    // Pause / resume and verify read-only land status surfaces paused at top level.
    land::pause(&store, None, "demo", Some("maintenance")).unwrap();
    let st_paused = land::status_ro(Some(&ro), Some("demo")).unwrap();
    assert_eq!(st_paused["paused"], true);
    assert_eq!(st_paused["pause_reason"], "maintenance");
    assert_eq!(st_paused["blocked"][0]["kind"], "paused");

    land::resume(&store, None, "demo").unwrap();
    let st_resumed = land::status_ro(Some(&ro), Some("demo")).unwrap();
    assert_eq!(st_resumed["paused"], false);
    assert!(st_resumed["blocked"].as_array().unwrap().is_empty());

    // Cancel sub2 -> local commit and checkout preserved!
    let cancel_out = land::cancel(
        &store,
        None,
        &LandCancelArgs {
            id: id2.clone(),
            reason: "rethinking".into(),
        },
    )
    .unwrap();
    assert_eq!(cancel_out["state"], "cancelled");
    assert_eq!(cancel_out["worktree_preserved"], true);
    assert_eq!(git(&repo_dir, &["rev-parse", "HEAD"]), sha2);
}

#[test]
fn release_breaker_fencing_and_live_only_clearing() {
    let dir = TempDir::new().unwrap();
    let repo_dir = dir.path().join("app");
    let base_sha = init_repo(&repo_dir);
    let db_path = dir.path().join("local-ci.db");
    let store = Store::open(&db_path).unwrap();

    let landed_marker = dir.path().join("landed.marker");
    let deployed_marker = dir.path().join("deployed.marker");
    let mut reg = make_registry("app", repo_dir.clone(), true);
    {
        let r = reg.repos.get_mut("app").unwrap();
        r.on_landed = vec![
            "/bin/sh".into(),
            "-c".into(),
            format!(
                "printf '%s' \"$LOCAL_CI_TERMINAL_SHA\" > '{}'",
                landed_marker.display()
            ),
        ];
        r.on_deployed = vec![
            "/bin/sh".into(),
            "-c".into(),
            format!(
                "printf '%s' \"$LOCAL_CI_RELEASE_ID\" > '{}'",
                deployed_marker.display()
            ),
        ];
    }

    // Trip a breaker fencing src/core/
    let tripped = land::trip_breaker(
        &store,
        None,
        "app",
        &base_sha,
        &["src/core/".into()],
        "crash on boot",
    )
    .unwrap();
    let breaker_id = tripped["breaker"]["breaker_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Status surfaces active breaker at top level.
    let ro = store.open_readonly().unwrap();
    let st = land::status_ro(Some(&ro), Some("app")).unwrap();
    assert_eq!(st["breakers"].as_array().unwrap().len(), 1);
    assert_eq!(st["blocked"][0]["kind"], "release_breaker");

    // Normal submission touching src/core/ is fenced!
    git(&repo_dir, &["checkout", "-b", "touch-core"]);
    fs::create_dir_all(repo_dir.join("src/core")).unwrap();
    fs::write(repo_dir.join("src/core/lib.rs"), "pub fn x() {}\n").unwrap();
    git(&repo_dir, &["add", "."]);
    git(&repo_dir, &["commit", "-m", "touch core"]);
    let fix_sha = git(&repo_dir, &["rev-parse", "HEAD"]);

    let fenced_err = land::submit(
        &store,
        None,
        &reg,
        &LandSubmitArgs {
            repo: repo_dir.to_string_lossy().into_owned(),
            task: Some("t_normal".into()),
            fixes_breaker: None,
            repair_of: None,
            intent_json: "{}".into(),
        },
    )
    .unwrap_err();
    assert!(
        format!("{fenced_err:#}").contains(&breaker_id),
        "expected breaker id in error: {fenced_err:#}"
    );

    // Submission with --fixes-breaker is accepted!
    let fix_sub = land::submit(
        &store,
        None,
        &reg,
        &LandSubmitArgs {
            repo: repo_dir.to_string_lossy().into_owned(),
            task: Some("t_fix".into()),
            fixes_breaker: Some(breaker_id.clone()),
            repair_of: None,
            intent_json: "{}".into(),
        },
    )
    .unwrap();
    let fix_sub_id = fix_sub["submission"]["submission_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Advance fix submission through Plane 1 to landed (triggers on_landed hook).
    store
        .transition_submission(&fix_sub_id, Plane1State::Integrating, "", None, None)
        .unwrap();
    store
        .transition_submission(&fix_sub_id, Plane1State::Verifying, "", None, None)
        .unwrap();
    store
        .transition_submission(&fix_sub_id, Plane1State::Publishing, "", None, None)
        .unwrap();
    mark_landed(
        &store,
        None,
        "app",
        reg.repo("app").unwrap(),
        &fix_sub_id,
        &fix_sha,
    )
    .unwrap();
    assert_eq!(fs::read_to_string(&landed_marker).unwrap(), fix_sha);

    // Advance Plane 2 release through every non-live stage; breaker MUST stay active!
    store
        .create_release("rel_1", "app", &fix_sha, Some(&base_sha), 1, Some("binsha"))
        .unwrap();
    for stage in [
        Plane2State::Building,
        Plane2State::Rehearsing,
        Plane2State::Diffing,
        Plane2State::CuttingOver,
    ] {
        let out = advance_release(
            &store,
            None,
            ReleaseAdvance {
                repo_name: "app",
                repo_cfg: reg.repo("app").unwrap(),
                release_id: "rel_1",
                next: stage,
                auto_reverted: false,
                submission_ids: std::slice::from_ref(&fix_sub_id),
            },
        )
        .unwrap();
        assert!(out["cleared_breakers"].as_array().unwrap().is_empty());
        assert_eq!(ro.list_breakers(Some("app"), true).unwrap().len(), 1);
    }

    // Only transitioning to Live clears the breaker and triggers on_deployed!
    let live_out = advance_release(
        &store,
        None,
        ReleaseAdvance {
            repo_name: "app",
            repo_cfg: reg.repo("app").unwrap(),
            release_id: "rel_1",
            next: Plane2State::Live,
            auto_reverted: false,
            submission_ids: std::slice::from_ref(&fix_sub_id),
        },
    )
    .unwrap();
    assert_eq!(
        live_out["cleared_breakers"].as_array().unwrap()[0].as_str(),
        Some(breaker_id.as_str())
    );
    assert!(ro.list_breakers(Some("app"), true).unwrap().is_empty());
    assert_eq!(fs::read_to_string(&deployed_marker).unwrap(), "rel_1");

    // Normal submissions touching src/core/ are now allowed again!
    let after = land::submit(
        &store,
        None,
        &reg,
        &LandSubmitArgs {
            repo: repo_dir.to_string_lossy().into_owned(),
            task: Some("t_after".into()),
            fixes_breaker: None,
            repair_of: None,
            intent_json: "{}".into(),
        },
    );
    assert!(after.is_ok());
}

#[test]
fn wt_lifecycle_hooks_safe_gc_cwd_holder_dirty_cancel_and_plane2_gate() {
    let dir = TempDir::new().unwrap();
    let repo_dir = dir.path().join("service");
    let targets_root = dir.path().join("build-targets");
    fs::create_dir_all(&targets_root).unwrap();
    std::env::set_var("LOCAL_CI_BUILD_TARGETS_DIR", &targets_root);
    let base_sha = init_repo(&repo_dir);

    let db_path = dir.path().join("local-ci.db");
    let store = Store::open(&db_path).unwrap();
    let hook_log = dir.path().join("wt_hook.log");
    let mut reg = make_registry("service", repo_dir.clone(), true);
    reg.repos.get_mut("service").unwrap().on_worktree_create = vec![
        "/bin/sh".into(),
        "-c".into(),
        format!(
            "printf '%s|%s' \"$LOCAL_CI_SLUG\" \"$CARGO_TARGET_DIR\" > '{}'",
            hook_log.display()
        ),
    ];

    // 1. Create worktree + paired NVMe target dir + hook.
    let created = wt::create(
        &store,
        None,
        &reg,
        &WtNewArgs {
            slug: "feat-safe".into(),
            repo: "service".into(),
            task: Some("t42".into()),
            base: None,
        },
    )
    .unwrap();
    let wt_path = PathBuf::from(created["lease"]["worktree_path"].as_str().unwrap());
    let target_dir = PathBuf::from(created["lease"]["target_dir"].as_str().unwrap());
    assert!(wt_path.is_dir());
    assert!(target_dir.is_dir());
    assert!(target_dir.starts_with(targets_root.join("service")));
    assert_eq!(
        fs::read_to_string(&hook_log).unwrap(),
        format!("feat-safe|{}", target_dir.display())
    );

    // Commit in worktree and submit.
    fs::write(wt_path.join("work.txt"), "ok\n").unwrap();
    git(&wt_path, &["add", "work.txt"]);
    git(&wt_path, &["commit", "-m", "work"]);
    let head_sha = git(&wt_path, &["rev-parse", "HEAD"]);

    let sub = land::submit(
        &store,
        None,
        &reg,
        &LandSubmitArgs {
            repo: wt_path.to_string_lossy().into_owned(),
            task: Some("t42".into()),
            fixes_breaker: None,
            repair_of: None,
            intent_json: "{}".into(),
        },
    )
    .unwrap();
    let sub_id = sub["submission"]["submission_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Land submission (deploy_state is still "pending" on Plane 2 repo).
    store
        .transition_submission(&sub_id, Plane1State::Integrating, "", None, None)
        .unwrap();
    store
        .transition_submission(&sub_id, Plane1State::Verifying, "", None, None)
        .unwrap();
    store
        .transition_submission(&sub_id, Plane1State::Publishing, "", None, None)
        .unwrap();
    store
        .transition_submission(&sub_id, Plane1State::Landed, "ok", Some(&head_sha), None)
        .unwrap();

    // GC must retain while deploy_state != live!
    let gc1 = wt::gc(
        &store,
        None,
        &reg,
        &WtGcArgs {
            repo: Some("service".into()),
            dry_run: false,
        },
    )
    .unwrap();
    assert!(gc1["reaped"].as_array().unwrap().is_empty());
    assert_eq!(gc1["retained"][0]["reason"], "deploy_not_live");

    // Promote release to live!
    store
        .create_release("rel_s1", "service", &head_sha, Some(&base_sha), 1, None)
        .unwrap();
    for st in [
        Plane2State::Building,
        Plane2State::Rehearsing,
        Plane2State::Diffing,
        Plane2State::CuttingOver,
        Plane2State::Live,
    ] {
        store
            .transition_release("rel_s1", st, false, std::slice::from_ref(&sub_id))
            .unwrap();
    }

    // Dirty worktree -> retained_dirty!
    fs::write(wt_path.join("untracked.tmp"), "dirty").unwrap();
    let gc2 = wt::gc(
        &store,
        None,
        &reg,
        &WtGcArgs {
            repo: Some("service".into()),
            dry_run: false,
        },
    )
    .unwrap();
    assert!(gc2["reaped"].as_array().unwrap().is_empty());
    assert_eq!(gc2["retained"][0]["reason"], "retained_dirty");
    fs::remove_file(wt_path.join("untracked.tmp")).unwrap();

    // Live /proc/*/cwd holder -> retained!
    let mut holder = Command::new("/bin/sleep")
        .arg("30")
        .current_dir(&wt_path)
        .spawn()
        .unwrap();
    let holder_pid = holder.id();
    let gc3 = wt::gc(
        &store,
        None,
        &reg,
        &WtGcArgs {
            repo: Some("service".into()),
            dry_run: false,
        },
    )
    .unwrap();
    assert!(gc3["reaped"].as_array().unwrap().is_empty());
    assert_eq!(gc3["retained"][0]["reason"], "live_cwd_holders");
    let pids: Vec<u64> = gc3["retained"][0]["pids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap())
        .collect();
    assert!(pids.contains(&(holder_pid as u64)));
    let _ = holder.kill();
    let _ = holder.wait();

    // Now clean, zero holders, HEAD == terminal_sha, deploy_state == live -> reaped!
    let gc_dry = wt::gc(
        &store,
        None,
        &reg,
        &WtGcArgs {
            repo: Some("service".into()),
            dry_run: true,
        },
    )
    .unwrap();
    assert_eq!(gc_dry["reaped"].as_array().unwrap().len(), 1);
    assert!(wt_path.exists());

    let gc_real = wt::gc(
        &store,
        None,
        &reg,
        &WtGcArgs {
            repo: Some("service".into()),
            dry_run: false,
        },
    )
    .unwrap();
    assert_eq!(gc_real["reaped"].as_array().unwrap().len(), 1);
    assert!(!wt_path.exists());
    assert!(!target_dir.exists());

    // Cancelled worktree lease is NEVER auto-reaped even if terminal_sha were set!
    let wt_cancel = wt::create(
        &store,
        None,
        &reg,
        &WtNewArgs {
            slug: "feat-cancel".into(),
            repo: "service".into(),
            task: Some("t99".into()),
            base: None,
        },
    )
    .unwrap();
    let wt_c_path = PathBuf::from(wt_cancel["lease"]["worktree_path"].as_str().unwrap());
    let lease_c_id = wt_cancel["lease"]["lease_id"].as_str().unwrap().to_owned();
    let sub_c = land::submit(
        &store,
        None,
        &reg,
        &LandSubmitArgs {
            repo: wt_c_path.to_string_lossy().into_owned(),
            task: Some("t99".into()),
            fixes_breaker: None,
            repair_of: None,
            intent_json: "{}".into(),
        },
    )
    .unwrap();
    let sub_c_id = sub_c["submission"]["submission_id"]
        .as_str()
        .unwrap()
        .to_owned();
    land::cancel(
        &store,
        None,
        &LandCancelArgs {
            id: sub_c_id,
            reason: "keep local".into(),
        },
    )
    .unwrap();
    let c_head = git(&wt_c_path, &["rev-parse", "HEAD"]);
    store.bind_lease_terminal_sha(&lease_c_id, &c_head).unwrap();

    let gc_cancel = wt::gc(
        &store,
        None,
        &reg,
        &WtGcArgs {
            repo: Some("service".into()),
            dry_run: false,
        },
    )
    .unwrap();
    assert!(gc_cancel["reaped"].as_array().unwrap().is_empty());
    assert_eq!(gc_cancel["retained"][0]["reason"], "cancelled_preserved");
    assert!(wt_c_path.exists());
}

#[test]
fn ring_30d_lawful_pruning_preserves_durable_tables_and_active_units() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("local-ci.db");
    let store = Store::open(&db_path).unwrap();

    let now = 200_000_000_000u64;
    let old = now - RING_30D_MS - 5_000;
    let fresh = now - 5_000;

    // Insert old & fresh spans.
    store
        .insert_stage_span(&StageSpanInput {
            span_id: "span_old".into(),
            job_id: Some(1),
            repo: "r".into(),
            diff_id: None,
            wave_id: None,
            release_id: None,
            plane: MACHINE_PLANE1.into(),
            stage: "verifying".into(),
            unit: "u1".into(),
            started_ms: old,
            ended_ms: Some(old + 100),
            wall_ms: 100,
            cpu_user_ms: None,
            cpu_sys_ms: None,
            peak_rss_bytes: None,
            io_bytes: None,
            cache_hits: None,
            cache_misses: None,
            work_units_json: "[]".into(),
            replay_token: None,
        })
        .unwrap();
    store
        .insert_stage_span(&StageSpanInput {
            span_id: "span_fresh".into(),
            job_id: Some(2),
            repo: "r".into(),
            diff_id: None,
            wave_id: None,
            release_id: None,
            plane: MACHINE_PLANE1.into(),
            stage: "verifying".into(),
            unit: "u2".into(),
            started_ms: fresh,
            ended_ms: Some(fresh + 100),
            wall_ms: 100,
            cpu_user_ms: None,
            cpu_sys_ms: None,
            peak_rss_bytes: None,
            io_bytes: None,
            cache_hits: None,
            cache_misses: None,
            work_units_json: "[]".into(),
            replay_token: None,
        })
        .unwrap();

    // Durable receipt + outbox rows (one old acked, one old unacked).
    store
        .index_receipt(&ReceiptIndexInput {
            receipt_sha256: "a".repeat(64),
            diff_id: None,
            repo: "r".into(),
            git_sha: "b".repeat(40),
            tree_sha: "c".repeat(40),
            prior_sha: "d".repeat(40),
            job_id: 1,
            run_id: 1,
            attempt: 1,
            mode: "landed".into(),
            verdict: "passed".into(),
            runner_binary_sha256: "e".repeat(64),
            verification_policy_sha256: "f".repeat(64),
            author_provenance_json: None,
            integrator_provenance_json: None,
            provenance_status: Some("verified".into()),
            issued_ms: old,
            verified_ms: Some(old),
            verdict_blob_sha256: None,
            plane1_stage_summary_json: "{}".into(),
            work_units_json: "[]".into(),
        })
        .unwrap();
    let seq1 = store.max_event_seq().unwrap();
    let seq2 = store
        .emit_event("r", "unacked.old", &serde_json::json!({}), false)
        .unwrap();
    // Backdate both events, ack only seq1, and insert an old exited transition + an old active transition.
    {
        let raw = Connection::open(&db_path).unwrap();
        raw.execute(
            "UPDATE events_outbox SET occurred_ms = ?1 WHERE seq IN (?2, ?3)",
            params![old as i64, seq1 as i64, seq2 as i64],
        )
        .unwrap();
        raw.execute(
            "INSERT INTO sm_transitions (machine_id, unit_id, from_stage, to_stage, entered_at_ms, exited_at_ms)
             VALUES ('ci.plane1_landing', 'exited_old', 'queued', 'landed', ?1, ?1)",
            params![old as i64],
        )
        .unwrap();
        raw.execute(
            "INSERT INTO sm_transitions (machine_id, unit_id, from_stage, to_stage, entered_at_ms, exited_at_ms)
             VALUES ('ci.plane1_landing', 'still_active_old', NULL, 'queued', ?1, NULL)",
            params![old as i64],
        )
        .unwrap();
    }
    store.ack_events_up_to(seq1).unwrap();

    let report = store.prune_ring_30d(now).unwrap();
    assert_eq!(report.deleted_spans, 1);
    assert_eq!(report.deleted_transitions, 1);
    assert_eq!(report.deleted_outbox, 1);

    // Durable receipt, fresh span, active transition, and unacked old outbox row are ALL preserved!
    let raw = Connection::open(&db_path).unwrap();
    let spans_left: i64 = raw
        .query_row("SELECT COUNT(*) FROM delivery_stage_spans", [], |r| {
            r.get(0)
        })
        .unwrap();
    let active_left: i64 = raw
        .query_row("SELECT COUNT(*) FROM v1_ci_sm_active_unit", [], |r| {
            r.get(0)
        })
        .unwrap();
    let outbox_left: i64 = raw
        .query_row("SELECT COUNT(*) FROM events_outbox", [], |r| r.get(0))
        .unwrap();
    let receipts_left: i64 = raw
        .query_row("SELECT COUNT(*) FROM v1_ci_receipt", [], |r| r.get(0))
        .unwrap();
    assert_eq!(spans_left, 1);
    assert_eq!(active_left, 1);
    assert_eq!(outbox_left, 1);
    assert_eq!(receipts_left, 1);

    // Non-existent DB path opens as None without creating a file.
    let missing = dir.path().join("does-not-exist.db");
    assert!(StoreReadOnly::open_if_exists(&missing).unwrap().is_none());
    assert!(!missing.exists());
}

#[test]
fn cli_contract_export_and_land_wt_roundtrip() {
    let dir = TempDir::new().unwrap();
    let repo_dir = dir.path().join("cli-repo");
    let data_dir = dir.path().join("data");
    let targets_dir = dir.path().join("targets");
    let out_dir = dir.path().join("contract");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&targets_dir).unwrap();
    init_repo(&repo_dir);

    let cfg_path = dir.path().join("repos.toml");
    let reg = make_registry("cli-repo", repo_dir.clone(), false);
    fs::write(&cfg_path, toml::to_string_pretty(&reg).unwrap()).unwrap();

    let bin = env!("CARGO_BIN_EXE_local-ci");
    let run_cli = |args: &[&str]| -> Value {
        let out = Command::new(bin)
            .env("LOCAL_CI_DATA_DIR", &data_dir)
            .env("LOCAL_CI_BUILD_TARGETS_DIR", &targets_dir)
            .env("LOCAL_CI_SOCKET", dir.path().join("nonexistent.sock"))
            .arg("--config")
            .arg(&cfg_path)
            .arg("--json")
            .args(args)
            .output()
            .expect("run local-ci");
        assert!(
            out.status.success(),
            "local-ci {:?} failed: stdout={} stderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).expect("valid json stdout")
    };

    // 1. Contract export via CLI.
    let exp = run_cli(&["contract", "export", "--out-dir", out_dir.to_str().unwrap()]);
    assert_eq!(exp["ok"], true);
    assert_eq!(exp["schema_version"], 1);
    assert_eq!(exp["contract_sha256"], contract_sha256_v1());
    assert!(out_dir.join("local-ci-views.v1.sql").is_file());
    assert!(out_dir.join("local-ci-machines.v1.json").is_file());

    // 2. Read-only land status on non-existent DB does NOT create local-ci.db!
    let st0 = run_cli(&["land", "status", "--repo", "cli-repo"]);
    assert_eq!(st0["ok"], true);
    assert!(!data_dir.join("local-ci.db").exists());

    // 3. wt new + wt list + land submit + land cancel + wt rm via CLI.
    let wt_new = run_cli(&[
        "wt", "new", "cli-slug", "--repo", "cli-repo", "--task", "t_cli",
    ]);
    assert_eq!(wt_new["ok"], true);
    let wt_path = wt_new["lease"]["worktree_path"]
        .as_str()
        .unwrap()
        .to_owned();

    let wt_list = run_cli(&["wt", "list", "--repo", "cli-repo"]);
    assert_eq!(wt_list["leases"].as_array().unwrap().len(), 1);

    let sub = run_cli(&["land", "submit", "--repo", &wt_path, "--task", "t_cli"]);
    assert_eq!(sub["ok"], true);
    let sub_id = sub["submission"]["submission_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let cancelled = run_cli(&["land", "cancel", &sub_id]);
    assert_eq!(cancelled["state"], "cancelled");
    assert_eq!(cancelled["worktree_preserved"], true);

    let removed = run_cli(&["wt", "rm", "cli-slug", "--repo", "cli-repo"]);
    assert_eq!(removed["ok"], true);
    assert_eq!(removed["lease"]["state"], "reaped");
}

fn make_test_engine(data_dir: &Path, etc_dir: &Path, registry: Registry) -> Engine {
    fs::create_dir_all(data_dir).unwrap();
    fs::create_dir_all(etc_dir).unwrap();
    let key = Ed25519KeyPair::from_seed_unchecked(&[42u8; 32]).unwrap();
    Engine::open_configured(
        data_dir,
        etc_dir.to_path_buf(),
        PathBuf::from("/usr/bin/true"),
        TrustMode::User,
        registry,
        key,
        Vec::new(),
        None,
        rustix::process::geteuid().as_raw(),
        "a".repeat(64),
    )
    .unwrap()
}

#[test]
fn plane1_conveyor_merges_verifies_lands_two_disjoint_branches_via_cas_and_records_receipts() {
    let dir = TempDir::new().unwrap();
    let repo_dir = dir.path().join("demo");
    let wt_a = dir.path().join("wt-a");
    let wt_b = dir.path().join("wt-b");
    let base_sha = init_repo(&repo_dir);

    git(
        &repo_dir,
        &[
            "worktree",
            "add",
            "-b",
            "feat-a",
            wt_a.to_str().unwrap(),
            "main",
        ],
    );
    fs::write(wt_a.join("alpha.txt"), "hello alpha\n").unwrap();
    git(&wt_a, &["add", "alpha.txt"]);
    git(&wt_a, &["commit", "-m", "add alpha"]);

    git(
        &repo_dir,
        &[
            "worktree",
            "add",
            "-b",
            "feat-b",
            wt_b.to_str().unwrap(),
            "main",
        ],
    );
    fs::write(wt_b.join("beta.txt"), "hello beta\n").unwrap();
    git(&wt_b, &["add", "beta.txt"]);
    git(&wt_b, &["commit", "-m", "add beta"]);

    let landed_log = dir.path().join("on_landed.log");
    let mut reg = make_registry("demo", repo_dir.clone(), false);
    {
        let r = reg.repos.get_mut("demo").unwrap();
        // Verify candidate tree contains both files or valid repo state.
        r.check = vec![
            "/bin/sh".into(),
            "-c".into(),
            "test -f README.md && (test -f alpha.txt || test -f beta.txt)".into(),
        ];
        r.on_landed = vec![
            "/bin/sh".into(),
            "-c".into(),
            format!(
                "printf '%s\\n' \"$LOCAL_CI_SUBMISSION_ID:$LOCAL_CI_TERMINAL_SHA\" >> '{}'",
                landed_log.display()
            ),
        ];
    }

    let engine = make_test_engine(&dir.path().join("data"), &dir.path().join("etc"), reg);

    let sub_a = engine
        .land_submit(&LandSubmitArgs {
            repo: wt_a.to_string_lossy().into_owned(),
            task: Some("task_a".into()),
            fixes_breaker: None,
            repair_of: None,
            intent_json: r#"{"summary":"alpha"}"#.into(),
        })
        .unwrap();
    let sub_a_id = sub_a["submission"]["submission_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let sub_b = engine
        .land_submit(&LandSubmitArgs {
            repo: wt_b.to_string_lossy().into_owned(),
            task: Some("task_b".into()),
            fixes_breaker: None,
            repair_of: None,
            intent_json: r#"{"summary":"beta"}"#.into(),
        })
        .unwrap();
    let sub_b_id = sub_b["submission"]["submission_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let out = engine.process_pending_submissions().unwrap();
    assert_eq!(out["ok"], true);
    assert_eq!(out["waves_landed"].as_array().unwrap().len(), 1);
    let landed_sha = out["waves_landed"][0]["head_sha"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(landed_sha, base_sha);

    // refs/heads/main advanced via CAS and contains BOTH disjoint files!
    assert_eq!(git(&repo_dir, &["rev-parse", MAIN]), landed_sha);
    assert_eq!(
        git(&repo_dir, &["show", &format!("{landed_sha}:alpha.txt")]),
        "hello alpha"
    );
    assert_eq!(
        git(&repo_dir, &["show", &format!("{landed_sha}:beta.txt")]),
        "hello beta"
    );

    // Submissions marked landed via mark_landed (on_landed hook fired for both).
    let ro = engine.store.open_readonly().unwrap();
    let row_a = ro.get_submission(&sub_a_id).unwrap().unwrap();
    let row_b = ro.get_submission(&sub_b_id).unwrap().unwrap();
    assert_eq!(row_a.state, Plane1State::Landed);
    assert_eq!(row_b.state, Plane1State::Landed);
    assert_eq!(row_a.terminal_sha.as_deref(), Some(landed_sha.as_str()));
    assert_eq!(row_b.terminal_sha.as_deref(), Some(landed_sha.as_str()));
    assert!(row_a.wave_id.is_some());
    assert_eq!(row_a.wave_id, row_b.wave_id);
    let hook_lines: Vec<String> = fs::read_to_string(&landed_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(hook_lines.len(), 2);

    // Waves, v1_ci_receipt, v1_delivery_stage_span, and wave.landed outbox are all populated!
    let waves = ro.list_waves(Some("demo")).unwrap();
    assert_eq!(waves.len(), 1);
    assert_eq!(waves[0].state, "landed");
    assert_eq!(waves[0].head_sha.as_deref(), Some(landed_sha.as_str()));

    let raw = Connection::open(engine.store.path()).unwrap();
    let receipt_count: i64 = raw
        .query_row(
            "SELECT COUNT(*) FROM v1_ci_receipt WHERE repository = 'demo' AND git_sha = ?1 AND verdict = 'passed'",
            params![&landed_sha],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(receipt_count, 1);

    let span_count: i64 = raw
        .query_row(
            "SELECT COUNT(*) FROM v1_delivery_stage_span WHERE repository = 'demo' AND machine_id = ?1 AND wave_id = ?2",
            params![MACHINE_PLANE1, &waves[0].wave_id],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        span_count >= 3,
        "expected integrating/verifying/publishing spans, got {span_count}"
    );

    let events = ro.events_since(0, false, 128).unwrap();
    assert!(events
        .iter()
        .any(|e| e.event_kind == "wave.landed" && e.payload["head_sha"] == landed_sha));

    // Cryptographic Plane 2 release verification accepts the conveyor-signed receipt!
    engine.verify_plane2_release("demo", &landed_sha).unwrap();
}

#[test]
fn plane1_conveyor_binary_splits_passing_and_failing_branches_cleanly() {
    let dir = TempDir::new().unwrap();
    let repo_dir = dir.path().join("split-repo");
    let wt_good = dir.path().join("wt-good");
    let wt_bad = dir.path().join("wt-bad");
    init_repo(&repo_dir);

    git(
        &repo_dir,
        &[
            "worktree",
            "add",
            "-b",
            "feat-good",
            wt_good.to_str().unwrap(),
            "main",
        ],
    );
    fs::write(wt_good.join("good.txt"), "healthy\n").unwrap();
    git(&wt_good, &["add", "good.txt"]);
    git(&wt_good, &["commit", "-m", "good branch"]);

    git(
        &repo_dir,
        &[
            "worktree",
            "add",
            "-b",
            "feat-bad",
            wt_bad.to_str().unwrap(),
            "main",
        ],
    );
    fs::write(wt_bad.join("POISON.txt"), "broken\n").unwrap();
    git(&wt_bad, &["add", "POISON.txt"]);
    git(&wt_bad, &["commit", "-m", "bad branch"]);

    let mut reg = make_registry("split-repo", repo_dir.clone(), false);
    // Reject any tree containing POISON.txt!
    reg.repos.get_mut("split-repo").unwrap().check =
        vec!["/bin/sh".into(), "-c".into(), "test ! -f POISON.txt".into()];

    let engine = make_test_engine(&dir.path().join("data"), &dir.path().join("etc"), reg);

    let sub_good = engine
        .land_submit(&LandSubmitArgs {
            repo: wt_good.to_string_lossy().into_owned(),
            task: Some("t_good".into()),
            fixes_breaker: None,
            repair_of: None,
            intent_json: "{}".into(),
        })
        .unwrap();
    let good_id = sub_good["submission"]["submission_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let sub_bad = engine
        .land_submit(&LandSubmitArgs {
            repo: wt_bad.to_string_lossy().into_owned(),
            task: Some("t_bad".into()),
            fixes_breaker: None,
            repair_of: None,
            intent_json: "{}".into(),
        })
        .unwrap();
    let bad_id = sub_bad["submission"]["submission_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let out = engine.process_pending_submissions().unwrap();
    assert_eq!(out["ok"], true);
    assert_eq!(out["splits"], 1);
    assert_eq!(out["waves_landed"].as_array().unwrap().len(), 1);
    assert_eq!(out["failed"].as_array().unwrap().len(), 1);
    assert_eq!(out["failed"][0]["submission_id"], bad_id);

    let ro = engine.store.open_readonly().unwrap();
    let good_row = ro.get_submission(&good_id).unwrap().unwrap();
    let bad_row = ro.get_submission(&bad_id).unwrap().unwrap();
    assert_eq!(good_row.state, Plane1State::Landed);
    assert_eq!(bad_row.state, Plane1State::Quarantined);
    assert!(
        bad_row.reason.contains("verification failed"),
        "unexpected failure reason: {}",
        bad_row.reason
    );

    // main contains good.txt and does NOT contain POISON.txt!
    let tip = git(&repo_dir, &["rev-parse", MAIN]);
    assert_eq!(
        git(&repo_dir, &["show", &format!("{tip}:good.txt")]),
        "healthy"
    );
    let poison_check = Command::new("/usr/bin/git")
        .arg("-C")
        .arg(&repo_dir)
        .args(["cat-file", "-e", &format!("{tip}:POISON.txt")])
        .output()
        .unwrap();
    assert!(!poison_check.status.success());

    // Parent wave marked "split", one child "landed", one child "failed".
    let waves = ro.list_waves(Some("split-repo")).unwrap();
    assert_eq!(waves.len(), 3);
    assert!(waves.iter().any(|w| w.state == "split"));
    assert!(waves.iter().any(|w| w.state == "landed"));
    assert!(waves.iter().any(|w| w.state == "failed"));
}

#[test]
fn plane2_coalesces_multiple_landed_waves_into_one_live_release_with_spans() {
    let dir = TempDir::new().unwrap();
    let repo_dir = dir.path().join("p2-app");
    let wt1 = dir.path().join("wt1");
    let wt2 = dir.path().join("wt2");
    init_repo(&repo_dir);

    let deploy_log = dir.path().join("deploy.log");
    let mut reg = make_registry("p2-app", repo_dir.clone(), false);
    {
        let r = reg.repos.get_mut("p2-app").unwrap();
        r.publish = Some(PublishConfig {
            dirs: vec![".".into()],
            required_files: vec![],
            preview_cmd: vec![],
            production_cmd: vec![
                "/bin/sh".into(),
                "-c".into(),
                format!(
                    "printf '%s:%s\\n' \"$LOCAL_CI_RELEASE_ID\" \"$LOCAL_CI_TARGET_SHA\" >> '{}'",
                    deploy_log.display()
                ),
            ],
            ..PublishConfig::default()
        });
    }
    let engine = make_test_engine(&dir.path().join("data"), &dir.path().join("etc"), reg);

    // Wave 1 lands.
    git(
        &repo_dir,
        &["worktree", "add", "-b", "w1", wt1.to_str().unwrap(), "main"],
    );
    fs::write(wt1.join("w1.txt"), "wave1\n").unwrap();
    git(&wt1, &["add", "w1.txt"]);
    git(&wt1, &["commit", "-m", "wave1"]);
    let s1 = engine
        .land_submit(&LandSubmitArgs {
            repo: wt1.to_string_lossy().into_owned(),
            task: Some("t_w1".into()),
            fixes_breaker: None,
            repair_of: None,
            intent_json: "{}".into(),
        })
        .unwrap();
    let s1_id = s1["submission"]["submission_id"]
        .as_str()
        .unwrap()
        .to_owned();
    engine.process_pending_submissions().unwrap();

    // Wave 2 lands BEFORE Plane 2 runs -> both waves should coalesce into ONE release!
    git(
        &repo_dir,
        &["worktree", "add", "-b", "w2", wt2.to_str().unwrap(), "main"],
    );
    fs::write(wt2.join("w2.txt"), "wave2\n").unwrap();
    git(&wt2, &["add", "w2.txt"]);
    git(&wt2, &["commit", "-m", "wave2"]);
    let s2 = engine
        .land_submit(&LandSubmitArgs {
            repo: wt2.to_string_lossy().into_owned(),
            task: Some("t_w2".into()),
            fixes_breaker: None,
            repair_of: None,
            intent_json: "{}".into(),
        })
        .unwrap();
    let s2_id = s2["submission"]["submission_id"]
        .as_str()
        .unwrap()
        .to_owned();
    engine.process_pending_submissions().unwrap();
    let latest_tip = git(&repo_dir, &["rev-parse", MAIN]);

    // Run Plane 2 once -> coalesces both landed waves into a single Live release!
    let rel_out = engine.process_pending_releases().unwrap();
    assert_eq!(rel_out["ok"], true);
    assert_eq!(rel_out["releases_live"].as_array().unwrap().len(), 1);
    let release_id = rel_out["releases_live"][0]["release_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(rel_out["releases_live"][0]["coalesced_diff_count"], 2);
    assert_eq!(rel_out["releases_live"][0]["target_sha"], latest_tip);

    let ro = engine.store.open_readonly().unwrap();
    let releases = ro.list_releases(Some("p2-app")).unwrap();
    assert_eq!(releases.len(), 1);
    assert_eq!(releases[0].release_id, release_id);
    assert_eq!(releases[0].stage, Plane2State::Live);
    assert_eq!(releases[0].coalesced_diff_count, 2);
    assert!(releases[0].activated_ms.is_some());

    // Both coalesced submissions marked deploy_state == "live".
    assert_eq!(
        ro.get_submission(&s1_id)
            .unwrap()
            .unwrap()
            .deploy_state
            .as_deref(),
        Some("live")
    );
    assert_eq!(
        ro.get_submission(&s2_id)
            .unwrap()
            .unwrap()
            .deploy_state
            .as_deref(),
        Some("live")
    );

    // Publish adapter ran exactly ONCE for the coalesced release!
    let log_lines: Vec<String> = fs::read_to_string(&deploy_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(log_lines, vec![format!("{release_id}:{latest_tip}")]);

    // v1_delivery_stage_span contains ci.plane2_release rows with non-null release_id!
    let raw = Connection::open(engine.store.path()).unwrap();
    let p2_spans: i64 = raw
        .query_row(
            "SELECT COUNT(*) FROM v1_delivery_stage_span
              WHERE repository = 'p2-app'
                AND machine_id = ?1
                AND release_id = ?2",
            params![MACHINE_PLANE2, &release_id],
            |r| r.get(0),
        )
        .unwrap();
    assert!(
        p2_spans >= 6,
        "expected coalescing..live Plane 2 spans, got {p2_spans}"
    );

    // Running Plane 2 again is a clean no-op (zero extra releases).
    let noop = engine.process_pending_releases().unwrap();
    assert!(noop["releases_live"].as_array().unwrap().is_empty());
    assert_eq!(ro.list_releases(Some("p2-app")).unwrap().len(), 1);
}

#[test]
fn plane2_consecutive_adapter_failures_revert_and_trip_release_breaker() {
    let dir = TempDir::new().unwrap();
    let repo_dir = dir.path().join("p2-fail");
    init_repo(&repo_dir);

    let mut reg = make_registry("p2-fail", repo_dir.clone(), false);
    reg.repos.get_mut("p2-fail").unwrap().publish = Some(PublishConfig {
        dirs: vec![".".into()],
        required_files: vec![],
        preview_cmd: vec![],
        production_cmd: vec![
            "/bin/sh".into(),
            "-c".into(),
            "echo 'deploy healthcheck failed' >&2; exit 1".into(),
        ],
        ..PublishConfig::default()
    });
    let engine = make_test_engine(&dir.path().join("data"), &dir.path().join("etc"), reg);

    // Helper: create a branch worktree, commit a unique file, submit, and land via Plane 1.
    let land_branch = |slug: &str, file: &str| {
        let wt = dir.path().join(slug);
        git(
            &repo_dir,
            &["worktree", "add", "-b", slug, wt.to_str().unwrap(), "main"],
        );
        fs::write(wt.join(file), format!("{slug}\n")).unwrap();
        git(&wt, &["add", file]);
        git(&wt, &["commit", "-m", slug]);
        engine
            .land_submit(&LandSubmitArgs {
                repo: wt.to_string_lossy().into_owned(),
                task: Some(format!("t_{slug}")),
                fixes_breaker: None,
                repair_of: None,
                intent_json: "{}".into(),
            })
            .unwrap();
        engine.process_pending_submissions().unwrap();
    };

    // Failure #1 -> transitions to Reverted, breaker not yet tripped (threshold = 2).
    land_branch("b1", "f1.txt");
    let r1 = engine.process_pending_releases().unwrap();
    assert_eq!(r1["releases_reverted"].as_array().unwrap().len(), 1);
    assert_eq!(r1["releases_reverted"][0]["consecutive_failures"], 1);
    assert!(r1["releases_reverted"][0]["tripped_breaker_id"].is_null());

    let ro = engine.store.open_readonly().unwrap();
    assert!(ro.list_breakers(Some("p2-fail"), true).unwrap().is_empty());

    // Failure #2 -> transitions to Reverted AND trips release_breaker!
    land_branch("b2", "f2.txt");
    let r2 = engine.process_pending_releases().unwrap();
    assert_eq!(r2["releases_reverted"].as_array().unwrap().len(), 1);
    assert_eq!(r2["releases_reverted"][0]["consecutive_failures"], 2);
    let breaker_id = r2["releases_reverted"][0]["tripped_breaker_id"]
        .as_str()
        .expect("expected release_breaker to trip on 2nd consecutive failure")
        .to_owned();

    let breakers = ro.list_breakers(Some("p2-fail"), true).unwrap();
    assert_eq!(breakers.len(), 1);
    assert_eq!(breakers[0].breaker_id, breaker_id);

    let releases = ro.list_releases(Some("p2-fail")).unwrap();
    assert_eq!(releases.len(), 2);
    assert!(releases
        .iter()
        .all(|r| r.stage == Plane2State::Reverted && r.auto_reverted));

    // A disjoint 3rd landed submission is held cleanly by the open release_breaker without thrashing!
    land_branch("b3", "unrelated.txt");
    let r3 = engine.process_pending_releases().unwrap();
    assert!(r3["releases_live"].as_array().unwrap().is_empty());
    assert!(r3["releases_reverted"].as_array().unwrap().is_empty());
    assert_eq!(r3["held_by_breaker"].as_array().unwrap().len(), 1);
    assert_eq!(
        r3["held_by_breaker"][0]["breaker_ids"][0].as_str(),
        Some(breaker_id.as_str())
    );
    // Still only 2 releases in DB (zero thrashing while breaker is tripped!).
    assert_eq!(ro.list_releases(Some("p2-fail")).unwrap().len(), 2);
}

#[test]
fn plane1_conveyor_quarantines_unresolvable_conflict_with_paths_and_lands_clean_sibling() {
    let dir = TempDir::new().unwrap();
    let repo_dir = dir.path().join("conflict-repo");
    let wt_a = dir.path().join("wt-a");
    let wt_b = dir.path().join("wt-b");
    let wt_c = dir.path().join("wt-c");
    init_repo(&repo_dir);

    // Branch A modifies README.md line 1.
    git(
        &repo_dir,
        &[
            "worktree",
            "add",
            "-b",
            "br-a",
            wt_a.to_str().unwrap(),
            "main",
        ],
    );
    fs::write(wt_a.join("README.md"), "branch-a\n").unwrap();
    git(&wt_a, &["add", "README.md"]);
    git(&wt_a, &["commit", "-m", "edit readme a"]);

    // Branch B modifies README.md line 1 differently -> unresolvable conflict on .md!
    git(
        &repo_dir,
        &[
            "worktree",
            "add",
            "-b",
            "br-b",
            wt_b.to_str().unwrap(),
            "main",
        ],
    );
    fs::write(wt_b.join("README.md"), "branch-b\n").unwrap();
    git(&wt_b, &["add", "README.md"]);
    git(&wt_b, &["commit", "-m", "edit readme b"]);

    // Branch C is completely disjoint.
    git(
        &repo_dir,
        &[
            "worktree",
            "add",
            "-b",
            "br-c",
            wt_c.to_str().unwrap(),
            "main",
        ],
    );
    fs::write(wt_c.join("clean.txt"), "clean\n").unwrap();
    git(&wt_c, &["add", "clean.txt"]);
    git(&wt_c, &["commit", "-m", "add clean"]);

    let reg = make_registry("conflict-repo", repo_dir.clone(), false);
    let engine = make_test_engine(&dir.path().join("data"), &dir.path().join("etc"), reg);

    let sub_a = engine
        .land_submit(&LandSubmitArgs {
            repo: wt_a.to_string_lossy().into_owned(),
            task: Some("ta".into()),
            fixes_breaker: None,
            repair_of: None,
            intent_json: "{}".into(),
        })
        .unwrap()["submission"]["submission_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let sub_b = engine
        .land_submit(&LandSubmitArgs {
            repo: wt_b.to_string_lossy().into_owned(),
            task: Some("tb".into()),
            fixes_breaker: None,
            repair_of: None,
            intent_json: "{}".into(),
        })
        .unwrap()["submission"]["submission_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let sub_c = engine
        .land_submit(&LandSubmitArgs {
            repo: wt_c.to_string_lossy().into_owned(),
            task: Some("tc".into()),
            fixes_breaker: None,
            repair_of: None,
            intent_json: "{}".into(),
        })
        .unwrap()["submission"]["submission_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let out = engine.process_pending_submissions().unwrap();
    assert_eq!(out["ok"], true);
    assert_eq!(out["conflicts"].as_array().unwrap().len(), 1);
    assert_eq!(out["conflicts"][0]["submission_id"], sub_b);
    assert_eq!(out["waves_landed"].as_array().unwrap().len(), 1);

    let ro = engine.store.open_readonly().unwrap();
    assert_eq!(
        ro.get_submission(&sub_a).unwrap().unwrap().state,
        Plane1State::Landed
    );
    assert_eq!(
        ro.get_submission(&sub_c).unwrap().unwrap().state,
        Plane1State::Landed
    );
    let row_b = ro.get_submission(&sub_b).unwrap().unwrap();
    assert_eq!(row_b.state, Plane1State::Quarantined);
    assert!(
        row_b.reason.starts_with("conflict:") && row_b.reason.contains("README.md"),
        "expected structured conflict path in reason: {}",
        row_b.reason
    );

    let tip = git(&repo_dir, &["rev-parse", MAIN]);
    assert_eq!(
        git(&repo_dir, &["show", &format!("{tip}:README.md")]),
        "branch-a"
    );
    assert_eq!(
        git(&repo_dir, &["show", &format!("{tip}:clean.txt")]),
        "clean"
    );
}
