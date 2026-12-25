use local_ci::break_glass::{
    AuthMethod, AuthorizationProof, AuthorizationRequest, BreakGlassDesktopArgs, DesktopAuthorizer,
};
use local_ci::config::{PublishConfig, Registry, Repo, TrustMode, MAIN};
use local_ci::engine::{plane2_slice_argv, Engine, MonotoneRepairTracker, RepairProgress};
use local_ci::land::{
    self, LandSubmitArgs, ReleaseCancelArgs, ReleaseRollbackArgs, ReleaseStatusArgs,
};
use local_ci::store::{LeaseState, Plane1State, Plane2State, Store, WavePublishIntent};
use local_ci::wt::{
    self, current_boot_id, ephemeral_owner_file, worktree_parent_for, EphemeralOwner, WtGcArgs,
    WtNewArgs,
};
use ring::signature::Ed25519KeyPair;
use rusqlite::{params, Connection};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::TcpListener;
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

fn base_repo(repo_path: PathBuf) -> Repo {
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
        artifacts: None,
        publish: None,
        on_worktree_create: vec![],
        on_landed: vec![],
        on_deployed: vec![],
        merge: None,
        integrator_cmd: vec![],
        repair_cmd: vec![],
        alert_cmd: vec![],
    }
}

fn make_registry(name: &str, repo: Repo) -> Registry {
    let mut repos = BTreeMap::new();
    repos.insert(name.to_owned(), repo);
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

fn make_engine(data_dir: &Path, etc_dir: &Path, reg: Registry) -> Engine {
    fs::create_dir_all(data_dir).unwrap();
    fs::create_dir_all(etc_dir).unwrap();
    let key = Ed25519KeyPair::from_seed_unchecked(&[55u8; 32]).unwrap();
    Engine::open_configured(
        data_dir,
        etc_dir.to_path_buf(),
        PathBuf::from("/usr/bin/true"),
        TrustMode::User,
        reg,
        key,
        Vec::new(),
        None,
        rustix::process::geteuid().as_raw(),
        "b".repeat(64),
    )
    .unwrap()
}

struct AllowPolkit;
impl DesktopAuthorizer for AllowPolkit {
    fn authorize_desktop(&self, req: &AuthorizationRequest) -> anyhow::Result<AuthorizationProof> {
        req.validate()?;
        Ok(AuthorizationProof {
            method: AuthMethod::PolkitDesktop,
            subject: format!("polkit:pid={}:uid={}", req.caller_pid, req.caller_uid),
            challenge_id: None,
            verified_at: local_ci::config::now(),
        })
    }
}

#[test]
fn plane1_runs_in_bwrap_unshare_net_records_targeted_mode_cache_hits_and_trailers() {
    if !Path::new("/usr/bin/bwrap").is_file() {
        return;
    }
    let dir = TempDir::new().unwrap();
    let repo_dir = dir.path().join("sandbox-repo");
    init_repo(&repo_dir);

    // Host loopback listener that MUST be unreachable inside `bwrap --unshare-net`!
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let mut repo = base_repo(repo_dir.clone());
    repo.verification = Some(local_ci::verdict::Verification {
        compiler: PathBuf::from("/usr/bin/true"),
        binary: "out/app".into(),
        stages: vec!["check".into(), "test".into()],
    });
    let verify_script = format!(
        r#"
set -eu
test "$PWD" = "/tmp/ci/src"
test "$LOCAL_CI_USER_MODE" = "1"
test "$LOCAL_CI_PLANE" = "1"
test -n "$LOCAL_CI_DIFF_BASE"
test -n "$LOCAL_CI_BUILD_SHA"
# Prove --unshare-net blocks connecting to host loopback port {port}!
if /usr/bin/bash -c "exec 3<>/dev/tcp/127.0.0.1/{port}" 2>/dev/null; then
    echo "network escape detected" >&2
    exit 99
fi
mkdir -p out
printf 'bin-%s' "$LOCAL_CI_BUILD_SHA" > out/app
hash=$(sha256sum out/app)
if [ "${{LOCAL_CI_FULL_GATE:-}}" = "1" ]; then
    mode="full"
    hits=0
else
    mode="targeted"
    hits=7
fi
cat > "$LOCAL_CI_VERDICT_PATH.tmp" <<JSON
{{
  "schema":"ci.verdict.v1","job_id":$LOCAL_CI_JOB_ID,"attempt":$LOCAL_CI_ATTEMPT,
  "sha":"$LOCAL_CI_BUILD_SHA","tree":"$LOCAL_CI_BUILD_TREE",
  "verification_policy_sha256":"$LOCAL_CI_VERIFICATION_POLICY_SHA256",
  "compiler_sha256":"$LOCAL_CI_COMPILER_SHA256","plan_sha256":"$LOCAL_CI_PLAN_SHA256",
  "binary_sha256":"${{hash%% *}}","verdict":"passed","mode":"$mode","duration_ms":15,
  "stages":[
    {{"name":"check","verdict":"passed","duration_ms":6,"cpu_ms":4,"peak_rss_bytes":4096,"cache_hits":$hits}},
    {{"name":"test","verdict":"passed","duration_ms":9,"cpu_ms":5,"peak_rss_bytes":8192,"cache_hits":2}}
  ],
  "work_units":{{"sql_queries":12,"migration_steps":null,"max_cone_depth":2,"max_reachable_tests":4,"test_only_count":1}},
  "cli_replay_token":"tok_cli","verify_replay_token":"tok_verify","cleanup":{{"dangling_paths":[]}}
}}
JSON
mv "$LOCAL_CI_VERDICT_PATH.tmp" "$LOCAL_CI_VERDICT_PATH"
"#
    );
    repo.check = vec!["/usr/bin/bash".into(), "-ec".into(), verify_script];

    let engine = make_engine(
        &dir.path().join("data"),
        &dir.path().join("etc"),
        make_registry("sandbox-repo", repo),
    );

    // Wave 1: no prior pass -> full mode.
    let wt1 = dir.path().join("wt1");
    git(
        &repo_dir,
        &["worktree", "add", "-b", "w1", wt1.to_str().unwrap(), "main"],
    );
    fs::write(wt1.join("f1.txt"), "one\n").unwrap();
    git(&wt1, &["add", "f1.txt"]);
    git(&wt1, &["commit", "-m", "wave 1"]);
    engine
        .land_submit(&LandSubmitArgs {
            repo: wt1.to_string_lossy().into_owned(),
            task: Some("t1".into()),
            fixes_breaker: None,
            repair_of: None,
            intent_json: "{}".into(),
        })
        .unwrap();
    let w1_out = engine.process_pending_submissions().unwrap();
    assert_eq!(w1_out["waves_landed"].as_array().unwrap().len(), 1);
    let sha1 = w1_out["waves_landed"][0]["head_sha"]
        .as_str()
        .unwrap()
        .to_owned();

    // Check trailers stamped on wave 1 commit!
    let msg1 = git(&repo_dir, &["log", "-1", "--format=%B", &sha1]);
    assert!(msg1.contains("Actor-Kind: service"), "{msg1}");
    assert!(msg1.contains("Agent-Role: integrator"), "{msg1}");
    assert!(
        msg1.contains("Integrator-Session: local-ci:conveyor"),
        "{msg1}"
    );
    assert!(
        msg1.contains("Integrator-Model: deterministic-merge-tree"),
        "{msg1}"
    );

    // Wave 2: prior wave 1 passed with same policy -> targeted mode with cache_hits!
    let wt2 = dir.path().join("wt2");
    git(
        &repo_dir,
        &["worktree", "add", "-b", "w2", wt2.to_str().unwrap(), "main"],
    );
    fs::write(wt2.join("f2.txt"), "two\n").unwrap();
    git(&wt2, &["add", "f2.txt"]);
    git(&wt2, &["commit", "-m", "wave 2"]);
    engine
        .land_submit(&LandSubmitArgs {
            repo: wt2.to_string_lossy().into_owned(),
            task: Some("t2".into()),
            fixes_breaker: None,
            repair_of: None,
            intent_json: "{}".into(),
        })
        .unwrap();
    let w2_out = engine.process_pending_submissions().unwrap();
    assert_eq!(w2_out["waves_landed"].as_array().unwrap().len(), 1);
    let sha2 = w2_out["waves_landed"][0]["head_sha"]
        .as_str()
        .unwrap()
        .to_owned();

    // Inspect receipts_index for mode="full" on wave 1 and mode="targeted" + cache_hits on wave 2!
    let conn = Connection::open(engine.store.path()).unwrap();
    let (mode1, prov1): (String, Option<String>) = conn
        .query_row(
            "SELECT mode, integrator_provenance_json FROM v1_ci_receipt WHERE git_sha = ?1",
            params![&sha1],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(mode1, "full");
    let prov1_val: Value = serde_json::from_str(prov1.as_deref().unwrap()).unwrap();
    assert_eq!(prov1_val["session"], "local-ci:conveyor");
    assert_eq!(prov1_val["model"], "deterministic-merge-tree");

    let (mode2, summary2, wu2): (String, String, String) = conn
        .query_row(
            "SELECT mode, plane1_stage_summary_json, work_units_json FROM v1_ci_receipt WHERE git_sha = ?1",
            params![&sha2],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(mode2, "targeted");
    let summary2_val: Value = serde_json::from_str(&summary2).unwrap();
    assert_eq!(summary2_val[0]["cache_hits"], 7);
    assert_eq!(summary2_val[1]["cache_hits"], 2);
    let wu2_val: Value = serde_json::from_str(&wu2).unwrap();
    assert_eq!(wu2_val["max_reachable_tests"], 4);

    // Cryptographic Plane 2 verification accepts wave 2!
    engine.verify_plane2_release("sandbox-repo", &sha2).unwrap();

    // reconcile_refs produces ZERO unsigned_main_advance events!
    let rec = engine.reconcile_refs(Some("sandbox-repo")).unwrap();
    assert_eq!(rec["ok"], true);
    assert_eq!(rec["unsigned_detected"], 0);
    assert_eq!(rec["repos"][0]["status"], "verified");
    let ro = engine.store.open_readonly().unwrap();
    assert!(ro
        .events_since(0, false, 256)
        .unwrap()
        .iter()
        .all(|e| e.event_kind != "unsigned_main_advance"));
}

#[test]
fn plane1_remote_cas_push_with_lease_and_publishing_wal_crash_reconciliation() {
    let dir = TempDir::new().unwrap();
    let bare = dir.path().join("origin.git");
    let repo_dir = dir.path().join("work");
    fs::create_dir_all(&bare).unwrap();
    git(&bare, &["init", "--bare", "-b", "main"]);
    let base_sha = init_repo(&repo_dir);
    git(
        &repo_dir,
        &["remote", "add", "origin", bare.to_str().unwrap()],
    );
    git(&repo_dir, &["push", "-u", "origin", "main"]);

    let data_dir = dir.path().join("data");
    let etc_dir = dir.path().join("etc");
    let reg = make_registry("work", base_repo(repo_dir.clone()));
    let engine = make_engine(&data_dir, &etc_dir, reg.clone());

    // 1. Normal remote CAS push advances BOTH origin/main and local main!
    let wt1 = dir.path().join("wt1");
    git(
        &repo_dir,
        &[
            "worktree",
            "add",
            "-b",
            "feat-1",
            wt1.to_str().unwrap(),
            "main",
        ],
    );
    fs::write(wt1.join("a.txt"), "alpha\n").unwrap();
    git(&wt1, &["add", "a.txt"]);
    git(&wt1, &["commit", "-m", "feat 1"]);
    engine
        .land_submit(&LandSubmitArgs {
            repo: wt1.to_string_lossy().into_owned(),
            task: Some("t1".into()),
            fixes_breaker: None,
            repair_of: None,
            intent_json: "{}".into(),
        })
        .unwrap();
    let out1 = engine.process_pending_submissions().unwrap();
    assert_eq!(out1["waves_landed"][0]["pushed_remote"], true);
    let sha1 = out1["waves_landed"][0]["head_sha"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_ne!(sha1, base_sha);
    assert_eq!(git(&bare, &["rev-parse", MAIN]), sha1);
    assert_eq!(git(&repo_dir, &["rev-parse", MAIN]), sha1);
    assert!(engine
        .store
        .open_readonly()
        .unwrap()
        .list_publishing_intents(Some("work"))
        .unwrap()
        .is_empty());

    // 2. Crash recovery Case A: remote already advanced to candidate_sha, local main is still at base!
    let wt2 = dir.path().join("wt2");
    git(
        &repo_dir,
        &[
            "worktree",
            "add",
            "-b",
            "feat-2",
            wt2.to_str().unwrap(),
            "main",
        ],
    );
    fs::write(wt2.join("b.txt"), "beta\n").unwrap();
    git(&wt2, &["add", "b.txt"]);
    git(&wt2, &["commit", "-m", "feat 2"]);
    let cand2 = git(&wt2, &["rev-parse", "HEAD"]);
    let tree2 = git(&wt2, &["rev-parse", "HEAD^{tree}"]);
    let sub2 = engine
        .land_submit(&LandSubmitArgs {
            repo: wt2.to_string_lossy().into_owned(),
            task: Some("t2".into()),
            fixes_breaker: None,
            repair_of: None,
            intent_json: "{}".into(),
        })
        .unwrap()["submission"]["submission_id"]
        .as_str()
        .unwrap()
        .to_owned();
    // Simulate crash right after pushing to origin, before local FF & mark_landed!
    engine
        .store
        .create_wave(
            "wave_crash_a",
            "work",
            &sha1,
            "publishing",
            std::slice::from_ref(&sub2),
        )
        .unwrap();
    engine
        .store
        .transition_submission(&sub2, Plane1State::Integrating, "", None, None)
        .unwrap();
    engine
        .store
        .transition_submission(&sub2, Plane1State::Verifying, "", None, None)
        .unwrap();
    engine
        .store
        .transition_submission(&sub2, Plane1State::Publishing, "publishing", None, None)
        .unwrap();
    engine
        .store
        .record_publishing_intent(&WavePublishIntent {
            wave_id: "wave_crash_a".into(),
            repo: "work".into(),
            base_sha: sha1.clone(),
            candidate_sha: cand2.clone(),
            tree_sha: tree2,
            policy_sha256: "c".repeat(64),
            job_id: None,
            created_ms: local_ci::config::now_ms(),
        })
        .unwrap();
    // Push cand2 directly to bare origin (local main remains at sha1).
    git(&wt2, &["push", "origin", &format!("{cand2}:{MAIN}")]);
    assert_eq!(git(&bare, &["rev-parse", MAIN]), cand2);
    assert_eq!(git(&repo_dir, &["rev-parse", MAIN]), sha1);

    // Restart engine -> startup reconciliation converges idempotently!
    drop(engine);
    let restarted = make_engine(&data_dir, &etc_dir, reg.clone());
    assert_eq!(git(&repo_dir, &["rev-parse", MAIN]), cand2);
    let ro = restarted.store.open_readonly().unwrap();
    assert_eq!(
        ro.get_submission(&sub2).unwrap().unwrap().state,
        Plane1State::Landed
    );
    assert!(ro.list_publishing_intents(Some("work")).unwrap().is_empty());
    // Idempotent second call!
    let rec_again = restarted.reconcile_publishing_waves().unwrap();
    assert!(rec_again["reconciled"].as_array().unwrap().is_empty());

    // 3. Crash recovery Case C: concurrent remote advance won -> aborts cleanly without touching origin!
    let wt3 = dir.path().join("wt3");
    git(
        &repo_dir,
        &[
            "worktree",
            "add",
            "-b",
            "feat-3",
            wt3.to_str().unwrap(),
            "main",
        ],
    );
    fs::write(wt3.join("c.txt"), "gamma\n").unwrap();
    git(&wt3, &["add", "c.txt"]);
    git(&wt3, &["commit", "-m", "feat 3"]);
    let cand3 = git(&wt3, &["rev-parse", "HEAD"]);
    let tree3 = git(&wt3, &["rev-parse", "HEAD^{tree}"]);
    let sub3 = restarted
        .land_submit(&LandSubmitArgs {
            repo: wt3.to_string_lossy().into_owned(),
            task: Some("t3".into()),
            fixes_breaker: None,
            repair_of: None,
            intent_json: "{}".into(),
        })
        .unwrap()["submission"]["submission_id"]
        .as_str()
        .unwrap()
        .to_owned();
    restarted
        .store
        .create_wave(
            "wave_crash_c",
            "work",
            &cand2,
            "publishing",
            std::slice::from_ref(&sub3),
        )
        .unwrap();
    restarted
        .store
        .transition_submission(&sub3, Plane1State::Integrating, "", None, None)
        .unwrap();
    restarted
        .store
        .transition_submission(&sub3, Plane1State::Verifying, "", None, None)
        .unwrap();
    restarted
        .store
        .transition_submission(&sub3, Plane1State::Publishing, "publishing", None, None)
        .unwrap();
    restarted
        .store
        .record_publishing_intent(&WavePublishIntent {
            wave_id: "wave_crash_c".into(),
            repo: "work".into(),
            base_sha: cand2.clone(),
            candidate_sha: cand3,
            tree_sha: tree3,
            policy_sha256: "c".repeat(64),
            job_id: None,
            created_ms: local_ci::config::now_ms(),
        })
        .unwrap();
    // Simulate concurrent pusher advancing origin/main to a different commit!
    let wt_other = dir.path().join("wt-other");
    git(
        &repo_dir,
        &[
            "worktree",
            "add",
            "-b",
            "other",
            wt_other.to_str().unwrap(),
            "main",
        ],
    );
    fs::write(wt_other.join("other.txt"), "concurrent\n").unwrap();
    git(&wt_other, &["add", "other.txt"]);
    git(&wt_other, &["commit", "-m", "concurrent push"]);
    let other_sha = git(&wt_other, &["rev-parse", "HEAD"]);
    git(
        &wt_other,
        &["push", "origin", &format!("{other_sha}:{MAIN}")],
    );

    let rec_c = restarted.reconcile_publishing_waves().unwrap();
    assert_eq!(rec_c["reconciled"][0]["outcome"], "aborted_diverged");
    assert_eq!(git(&bare, &["rev-parse", MAIN]), other_sha);
    assert_eq!(
        restarted
            .store
            .open_readonly()
            .unwrap()
            .get_submission(&sub3)
            .unwrap()
            .unwrap()
            .state,
        Plane1State::Quarantined
    );
}

#[test]
fn plane2_enforces_ed25519_sig_wraps_release_slice_and_supersedes_pre_cutover() {
    // 1. Verify systemd-run --user --scope --collect --quiet --slice=local-ci-release.slice wrapping!
    let wrapped = plane2_slice_argv(&["/usr/bin/echo".into(), "hi".into()], true);
    assert_eq!(
        wrapped,
        vec![
            "/usr/bin/systemd-run",
            "--user",
            "--scope",
            "--collect",
            "--quiet",
            "--slice=local-ci-release.slice",
            "--",
            "/usr/bin/echo",
            "hi",
        ]
    );
    assert_eq!(
        plane2_slice_argv(&["/usr/bin/echo".into(), "hi".into()], false),
        vec!["/usr/bin/echo", "hi"]
    );

    let dir = TempDir::new().unwrap();
    let repo_dir = dir.path().join("p2-super");
    let base_sha = init_repo(&repo_dir);
    let stage_log = dir.path().join("stages.log");

    // 2. Cryptographic signature enforcement: unsigned landed submission MUST NOT run release_cmd!
    let mut repo = base_repo(repo_dir.clone());
    repo.publish = Some(PublishConfig {
        release_cmd: vec![
            "/bin/sh".into(),
            "-c".into(),
            format!("printf '%s\\n' \"$*\" >> '{}'", stage_log.display()),
            "adapter".into(),
        ],
        ..PublishConfig::default()
    });
    let engine = make_engine(
        &dir.path().join("data"),
        &dir.path().join("etc"),
        make_registry("p2-super", repo),
    );

    let wt_unverified = dir.path().join("wt-unverified");
    git(
        &repo_dir,
        &[
            "worktree",
            "add",
            "-b",
            "unverified",
            wt_unverified.to_str().unwrap(),
            "main",
        ],
    );
    fs::write(wt_unverified.join("u.txt"), "unsigned\n").unwrap();
    git(&wt_unverified, &["add", "u.txt"]);
    git(&wt_unverified, &["commit", "-m", "unsigned"]);
    let unverified_sha = git(&wt_unverified, &["rev-parse", "HEAD"]);
    let sub_u = engine
        .land_submit(&LandSubmitArgs {
            repo: wt_unverified.to_string_lossy().into_owned(),
            task: Some("tu".into()),
            fixes_breaker: None,
            repair_of: None,
            intent_json: "{}".into(),
        })
        .unwrap()["submission"]["submission_id"]
        .as_str()
        .unwrap()
        .to_owned();
    engine
        .store
        .transition_submission(&sub_u, Plane1State::Integrating, "", None, None)
        .unwrap();
    engine
        .store
        .transition_submission(&sub_u, Plane1State::Verifying, "", None, None)
        .unwrap();
    engine
        .store
        .transition_submission(&sub_u, Plane1State::Publishing, "", None, None)
        .unwrap();
    engine
        .store
        .transition_submission(
            &sub_u,
            Plane1State::Landed,
            "unsigned",
            Some(&unverified_sha),
            Some("pending"),
        )
        .unwrap();

    let blocked = engine.process_pending_releases().unwrap();
    assert_eq!(
        blocked["rejected_unauthorized"].as_array().unwrap().len(),
        1
    );
    assert!(blocked["releases_live"].as_array().unwrap().is_empty());
    assert!(
        !stage_log.exists(),
        "release_cmd must NEVER run without receipt or break-glass!"
    );

    // Mint an unexpired exact-SHA V-04-BREAK-GLASS exception -> now Plane 2 executes all 4 stages!
    engine
        .break_glass_desktop(
            &BreakGlassDesktopArgs {
                repo: "p2-super".into(),
                sha: unverified_sha.clone(),
                reason: "emergency release".into(),
                ttl_secs: 600,
            },
            std::process::id(),
            rustix::process::geteuid().as_raw(),
            &AllowPolkit,
        )
        .unwrap();
    let allowed = engine.process_pending_releases().unwrap();
    assert_eq!(allowed["releases_live"].as_array().unwrap().len(), 1);
    let logged = fs::read_to_string(&stage_log).unwrap();
    assert!(logged.contains("--stage building"), "{logged}");
    assert!(logged.contains("--stage rehearsing"), "{logged}");
    assert!(logged.contains("--stage diffing"), "{logged}");
    assert!(logged.contains("--stage cutting_over"), "{logged}");
    assert!(
        logged.contains(&format!("--target {unverified_sha}")),
        "{logged}"
    );
    assert!(logged.contains(&format!("--from {base_sha}")), "{logged}");

    // 3. Pre-cutover supersession: while release 1 is in Building, wave 2 lands in DB ->
    // release 1 supersedes BEFORE CuttingOver and release 2 cuts over ONCE on wave 2!
    let dir2 = TempDir::new().unwrap();
    let repo_dir2 = dir2.path().join("p2-burst");
    init_repo(&repo_dir2);
    let cutover_log = dir2.path().join("cutover.log");
    let flag_file = dir2.path().join("triggered");

    // Pre-create wave 1 and wave 2 branches.
    let wt_w1 = dir2.path().join("w1");
    git(
        &repo_dir2,
        &[
            "worktree",
            "add",
            "-b",
            "w1",
            wt_w1.to_str().unwrap(),
            "main",
        ],
    );
    fs::write(wt_w1.join("w1.txt"), "1\n").unwrap();
    git(&wt_w1, &["add", "w1.txt"]);
    git(&wt_w1, &["commit", "-m", "w1"]);

    let wt_w2 = dir2.path().join("w2");
    git(
        &repo_dir2,
        &[
            "worktree",
            "add",
            "-b",
            "w2",
            wt_w2.to_str().unwrap(),
            "main",
        ],
    );
    fs::write(wt_w2.join("w2.txt"), "2\n").unwrap();
    git(&wt_w2, &["add", "w2.txt"]);
    git(&wt_w2, &["commit", "-m", "w2"]);

    let data_dir2 = dir2.path().join("data");
    let db_path2 = data_dir2.join("local-ci.db");
    let mut repo2 = base_repo(repo_dir2.clone());
    // build_cmd simulates a second wave landing while release 1 is still in Building by flipping
    // a pre-landed wave 2 submission's deploy_state from 'live' (masked) to 'pending' on first run!
    repo2.publish = Some(PublishConfig {
        build_cmd: vec![
            "/bin/sh".into(),
            "-c".into(),
            format!(
                "if [ ! -f '{flag}' ]; then touch '{flag}'; sqlite3 '{db}' \"UPDATE submissions SET deploy_state = 'pending' WHERE task_id = 't_w2';\"; fi",
                flag = flag_file.display(),
                db = db_path2.display(),
            ),
        ],
        production_cmd: vec![
            "/bin/sh".into(),
            "-c".into(),
            format!(
                "printf '%s\\n' \"$LOCAL_CI_TARGET_SHA\" >> '{}'",
                cutover_log.display()
            ),
        ],
        ..PublishConfig::default()
    });
    let engine2 = make_engine(
        &data_dir2,
        &dir2.path().join("etc"),
        make_registry("p2-burst", repo2),
    );

    // Land wave 1 via Plane 1.
    engine2
        .land_submit(&LandSubmitArgs {
            repo: wt_w1.to_string_lossy().into_owned(),
            task: Some("t_w1".into()),
            fixes_breaker: None,
            repair_of: None,
            intent_json: "{}".into(),
        })
        .unwrap();
    engine2.process_pending_submissions().unwrap();

    // Land wave 2 via Plane 1 (so it has a real signed Ed25519 receipt!), then temporarily mask
    // its deploy_state so release 1 starts on wave 1 and gets superseded mid-Building by wave 2!
    let s2_id = engine2
        .land_submit(&LandSubmitArgs {
            repo: wt_w2.to_string_lossy().into_owned(),
            task: Some("t_w2".into()),
            fixes_breaker: None,
            repair_of: None,
            intent_json: "{}".into(),
        })
        .unwrap()["submission"]["submission_id"]
        .as_str()
        .unwrap()
        .to_owned();
    engine2.process_pending_submissions().unwrap();
    let tip2 = git(&repo_dir2, &["rev-parse", MAIN]);
    {
        let raw = Connection::open(&db_path2).unwrap();
        raw.execute(
            "UPDATE submissions SET deploy_state = 'live' WHERE submission_id = ?1",
            params![&s2_id],
        )
        .unwrap();
    }

    let sup_out = engine2.process_pending_releases().unwrap();
    assert_eq!(sup_out["releases_superseded"].as_array().unwrap().len(), 1);
    assert_eq!(sup_out["releases_live"].as_array().unwrap().len(), 1);
    assert_eq!(sup_out["releases_live"][0]["target_sha"], tip2);
    // production_cmd (cutover) executed EXACTLY ONCE — only for tip2, NEVER for wave 1!
    let cutovers: Vec<String> = fs::read_to_string(&cutover_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(cutovers, vec![tip2]);
}

#[test]
fn plane2_bisects_coalesced_failure_submits_clean_auto_revert_and_trips_breaker_on_conflict() {
    let dir = TempDir::new().unwrap();
    let repo_dir = dir.path().join("p2-bisect");
    init_repo(&repo_dir);
    let alert_log = dir.path().join("alerts.log");

    let mut repo = base_repo(repo_dir.clone());
    repo.publish = Some(PublishConfig {
        rehearse_cmd: vec![
            "/bin/sh".into(),
            "-c".into(),
            "test ! -f BAD_RUNTIME.txt".into(),
        ],
        ..PublishConfig::default()
    });
    repo.alert_cmd = vec![
        "/bin/sh".into(),
        "-c".into(),
        format!(
            "printf '%s\\n' \"$LOCAL_CI_ALERT_KIND\" >> '{}'",
            alert_log.display()
        ),
    ];

    let engine = make_engine(
        &dir.path().join("data"),
        &dir.path().join("etc"),
        make_registry("p2-bisect", repo),
    );

    let land_one = |slug: &str, file: &str, body: &str| -> String {
        let wt = dir.path().join(slug);
        git(
            &repo_dir,
            &["worktree", "add", "-b", slug, wt.to_str().unwrap(), "main"],
        );
        fs::write(wt.join(file), body).unwrap();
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
        let out = engine.process_pending_submissions().unwrap();
        out["waves_landed"][0]["head_sha"]
            .as_str()
            .unwrap()
            .to_owned()
    };

    // Baseline live release on commit 0.
    let _c0 = land_one("c0", "base.txt", "ok0\n");
    assert_eq!(
        engine.process_pending_releases().unwrap()["releases_live"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Coalesced 3-commit burst: c1 (good), c2 (CULPRIT!), c3 (good, disjoint).
    let _c1 = land_one("c1", "ok1.txt", "ok1\n");
    let c2_culprit = land_one("c2", "BAD_RUNTIME.txt", "boom\n");
    let _c3 = land_one("c3", "ok3.txt", "ok3\n");

    let fail_out = engine.process_pending_releases().unwrap();
    let rev = &fail_out["releases_reverted"][0];
    assert_eq!(rev["bisected"], true);
    assert_eq!(
        rev["culprit_sha"].as_str(),
        Some(c2_culprit.as_str()),
        "binary search must isolate exact culprit c2"
    );
    let revert_sub_id = rev["auto_revert_submission_id"]
        .as_str()
        .expect("expected clean auto-revert submission")
        .to_owned();

    // Auto-revert submission MUST be tagged repair_eligible = false in Plane 1!
    let ro = engine.store.open_readonly().unwrap();
    let rev_sub = ro.get_submission(&revert_sub_id).unwrap().unwrap();
    let rev_intent: Value = serde_json::from_str(&rev_sub.intent_json).unwrap();
    assert_eq!(rev_intent["repair_eligible"], false);
    assert_eq!(rev_intent["auto_revert_of"], c2_culprit);

    // Landing the auto-revert via Plane 1 removes BAD_RUNTIME.txt while keeping ok1.txt & ok3.txt!
    engine.process_pending_submissions().unwrap();
    let tip = git(&repo_dir, &["rev-parse", MAIN]);
    assert_eq!(git(&repo_dir, &["show", &format!("{tip}:ok1.txt")]), "ok1");
    assert_eq!(git(&repo_dir, &["show", &format!("{tip}:ok3.txt")]), "ok3");
    assert!(!Command::new("/usr/bin/git")
        .args([
            "-C",
            repo_dir.to_str().unwrap(),
            "cat-file",
            "-e",
            &format!("{tip}:BAD_RUNTIME.txt")
        ])
        .status()
        .unwrap()
        .success());
    // And Plane 2 now goes Live!
    assert_eq!(
        engine.process_pending_releases().unwrap()["releases_live"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Now test conflicting auto-revert -> trips scoped ReleaseBreaker fencing culprit footprint + fires alert!
    let c4_culprit = land_one("c4", "BAD_RUNTIME.txt", "line1-v1\n");
    let _c5_conflict = land_one("c5", "BAD_RUNTIME.txt", "line1-v2-conflict\n");
    let conflict_out = engine.process_pending_releases().unwrap();
    let crev = &conflict_out["releases_reverted"][0];
    assert_eq!(crev["bisected"], true);
    assert_eq!(crev["culprit_sha"].as_str(), Some(c4_culprit.as_str()));
    assert!(crev["auto_revert_submission_id"].is_null());
    let brk_id = crev["tripped_breaker_id"]
        .as_str()
        .expect("expected scoped ReleaseBreaker when auto-revert conflicts");
    let breakers = ro.list_breakers(Some("p2-bisect"), true).unwrap();
    assert_eq!(breakers.len(), 1);
    assert_eq!(breakers[0].breaker_id, brk_id);
    assert_eq!(breakers[0].fenced_footprint, vec!["BAD_RUNTIME.txt"]);
    assert!(fs::read_to_string(&alert_log)
        .unwrap()
        .contains("release_breaker_tripped"));
}

#[test]
fn cli_release_status_cancel_and_rollback_roundtrip() {
    let dir = TempDir::new().unwrap();
    let repo_dir = dir.path().join("rel-cli");
    let data_dir = dir.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let base_sha = init_repo(&repo_dir);
    let rb_log = dir.path().join("rollback.log");

    let mut repo = base_repo(repo_dir.clone());
    repo.publish = Some(PublishConfig {
        release_cmd: vec![
            "/bin/sh".into(),
            "-c".into(),
            format!("printf '%s\\n' \"$*\" >> '{}'", rb_log.display()),
            "rel".into(),
        ],
        ..PublishConfig::default()
    });
    let reg = make_registry("rel-cli", repo);
    let cfg_path = dir.path().join("repos.toml");
    fs::write(&cfg_path, toml::to_string_pretty(&reg).unwrap()).unwrap();

    let store = Store::open(&data_dir.join("local-ci.db")).unwrap();
    let target_sha = "1".repeat(40);
    store
        .create_release(
            "rel_active",
            "rel-cli",
            &target_sha,
            Some(&base_sha),
            1,
            None,
        )
        .unwrap();
    store
        .transition_release("rel_active", Plane2State::Building, false, &[])
        .unwrap();

    let bin = env!("CARGO_BIN_EXE_local-ci");
    let run_cli = |args: &[&str]| -> Value {
        let out = Command::new(bin)
            .env("LOCAL_CI_DATA_DIR", &data_dir)
            .env("LOCAL_CI_SOCKET", dir.path().join("no.sock"))
            .env("LOCAL_CI_NO_SYSTEMD_RUN", "1")
            .arg("--config")
            .arg(&cfg_path)
            .arg("--json")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "local-ci {:?} failed: stdout={} stderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };

    // 1. release status (strictly read-only: zero DB/event writes!)
    let counts_before = store.open_readonly().unwrap().row_counts().unwrap();
    let st = run_cli(&["release", "status", "--repo", "rel-cli"]);
    assert_eq!(st["ok"], true);
    assert_eq!(st["releases"].as_array().unwrap().len(), 1);
    assert_eq!(
        store.open_readonly().unwrap().row_counts().unwrap(),
        counts_before
    );

    // 2. release cancel
    let cancelled = run_cli(&[
        "release",
        "cancel",
        "--repo",
        "rel-cli",
        "--release-id",
        "rel_active",
    ]);
    assert_eq!(cancelled["ok"], true);
    assert_eq!(cancelled["release"]["stage"], "failed");

    // 3. release rollback on a Live release
    store
        .create_release("rel_live", "rel-cli", &target_sha, Some(&base_sha), 1, None)
        .unwrap();
    for st in [
        Plane2State::Building,
        Plane2State::Rehearsing,
        Plane2State::Diffing,
        Plane2State::CuttingOver,
        Plane2State::Live,
    ] {
        store
            .transition_release("rel_live", st, false, &[])
            .unwrap();
    }
    let rb = run_cli(&[
        "release",
        "rollback",
        "--repo",
        "rel-cli",
        "--release-id",
        "rel_live",
    ]);
    assert_eq!(rb["ok"], true);
    assert_eq!(rb["release"]["stage"], "reverted");
    assert_eq!(rb["rolled_back_to"], base_sha);
    let logged = fs::read_to_string(&rb_log).unwrap();
    assert!(logged.contains("--stage rollback"), "{logged}");
    assert!(logged.contains(&format!("--target {base_sha}")), "{logged}");

    // Also test direct library helpers cleanly.
    let ro = store.open_readonly().unwrap();
    let st_direct = land::release_status_ro(Some(&ro), Some("rel-cli"), Some("rel_live")).unwrap();
    assert_eq!(st_direct["releases"][0]["stage"], "reverted");
    assert!(land::release_cancel(
        &store,
        None,
        &ReleaseCancelArgs {
            repo: Some("rel-cli".into()),
            release_id: "rel_live".into(),
            reason: "already terminal".into(),
        },
    )
    .is_err());
    assert!(land::release_rollback(
        &store,
        None,
        &reg,
        &ReleaseRollbackArgs {
            repo: Some("rel-cli".into()),
            release_id: Some("rel_live".into()),
        },
    )
    .is_err());
    let _ = ReleaseStatusArgs {
        repo: None,
        release_id: None,
    };
}

#[test]
fn monotone_repair_tracker_tier1_integrator_and_ephemeral_repair_hooks() {
    // 1. Mathematical termination of MonotoneRepairTracker (Seen + strict subset FailSet_k ⊂ FailSet_{k-1}).
    let set =
        |items: &[&str]| -> BTreeSet<String> { items.iter().map(|s| (*s).to_owned()).collect() };
    let mut tr = MonotoneRepairTracker::new(4);
    assert_eq!(
        tr.record_fail_set(set(&["e1", "e2", "e3"])),
        RepairProgress::Improved { remaining: 3 }
    );
    assert_eq!(
        tr.record_fail_set(set(&["e1", "e2"])),
        RepairProgress::Improved { remaining: 2 }
    );
    // Cycle detected!
    assert_eq!(
        tr.record_fail_set(set(&["e1", "e2"])),
        RepairProgress::StalledCycle
    );
    // Introducing a new failure (not a strict subset) halts immediately!
    assert_eq!(
        tr.record_fail_set(set(&["e4"])),
        RepairProgress::StalledNonMonotone
    );
    assert_eq!(
        tr.record_fail_set(set(&["e1"])),
        RepairProgress::Improved { remaining: 1 }
    );
    assert_eq!(tr.record_fail_set(set(&[])), RepairProgress::Passed);

    // Exhaustion bound check
    let mut tr_small = MonotoneRepairTracker::new(1);
    assert_eq!(
        tr_small.record_fail_set(set(&["a", "b", "c"])),
        RepairProgress::Improved { remaining: 3 }
    );
    assert_eq!(
        tr_small.record_fail_set(set(&["a", "b"])),
        RepairProgress::Improved { remaining: 2 }
    );
    assert_eq!(
        tr_small.record_fail_set(set(&["a"])),
        RepairProgress::Exhausted
    );

    // 2. Tier 1 Neutral Integrator resolves a conflict in .ephemeral/integrate-* + tears down + alerts!
    let dir = TempDir::new().unwrap();
    let repo_dir = dir.path().join("tier1-repo");
    init_repo(&repo_dir);
    let alert_log = dir.path().join("alerts.log");

    let wt_a = dir.path().join("wt-a");
    let wt_b = dir.path().join("wt-b");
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
    fs::write(wt_a.join("README.md"), "line-a\n").unwrap();
    git(&wt_a, &["add", "README.md"]);
    git(&wt_a, &["commit", "-m", "edit a"]);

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
    fs::write(wt_b.join("README.md"), "line-b\n").unwrap();
    git(&wt_b, &["add", "README.md"]);
    git(&wt_b, &["commit", "-m", "edit b"]);

    let mut repo = base_repo(repo_dir.clone());
    // Integrator combines both edits cleanly inside the ephemeral checkout!
    repo.integrator_cmd = vec![
        "/bin/sh".into(),
        "-c".into(),
        "test \"$LOCAL_CI_ROLE\" = integrator && printf 'line-a\\nline-b\\n' > README.md".into(),
    ];
    repo.alert_cmd = vec![
        "/bin/sh".into(),
        "-c".into(),
        format!(
            "printf '%s\\n' \"$LOCAL_CI_ALERT_KIND\" >> '{}'",
            alert_log.display()
        ),
    ];
    let engine = make_engine(
        &dir.path().join("data"),
        &dir.path().join("etc"),
        make_registry("tier1-repo", repo),
    );
    engine
        .land_submit(&LandSubmitArgs {
            repo: wt_a.to_string_lossy().into_owned(),
            task: Some("ta".into()),
            fixes_breaker: None,
            repair_of: None,
            intent_json: "{}".into(),
        })
        .unwrap();
    engine
        .land_submit(&LandSubmitArgs {
            repo: wt_b.to_string_lossy().into_owned(),
            task: Some("tb".into()),
            fixes_breaker: None,
            repair_of: None,
            intent_json: "{}".into(),
        })
        .unwrap();
    let out = engine.process_pending_submissions().unwrap();
    assert!(out["conflicts"].as_array().unwrap().is_empty());
    assert_eq!(out["waves_landed"].as_array().unwrap().len(), 1);
    let tip = git(&repo_dir, &["rev-parse", MAIN]);
    assert_eq!(
        git(&repo_dir, &["show", &format!("{tip}:README.md")]),
        "line-a\nline-b"
    );
    assert!(fs::read_to_string(&alert_log)
        .unwrap()
        .contains("arbiter_decision_landed"));
    // Ephemeral checkout MUST be torn down unconditionally!
    let eph_dir = worktree_parent_for(&repo_dir).unwrap().join(".ephemeral");
    if eph_dir.exists() {
        assert_eq!(fs::read_dir(&eph_dir).unwrap().count(), 0);
    }

    // 3. Ephemeral Bugfix Repair shrinks FailSet {bug_a, bug_b} -> {bug_b} -> pass!
    let dir_r = TempDir::new().unwrap();
    let repo_r = dir_r.path().join("repair-repo");
    init_repo(&repo_r);
    let wt_r = dir_r.path().join("wt-r");
    git(
        &repo_r,
        &[
            "worktree",
            "add",
            "-b",
            "br-r",
            wt_r.to_str().unwrap(),
            "main",
        ],
    );
    fs::write(wt_r.join("bug_a.txt"), "broken\n").unwrap();
    fs::write(wt_r.join("bug_b.txt"), "broken\n").unwrap();
    git(&wt_r, &["add", "."]);
    git(&wt_r, &["commit", "-m", "two bugs"]);

    let mut rcfg = base_repo(repo_r.clone());
    rcfg.check = vec![
        "/bin/sh".into(),
        "-c".into(),
        "rc=0; if [ -f bug_a.txt ]; then echo 'SIG:bug_a' >&2; rc=1; fi; if [ -f bug_b.txt ]; then echo 'SIG:bug_b' >&2; rc=1; fi; exit $rc".into(),
    ];
    rcfg.repair_cmd = vec![
        "/bin/sh".into(),
        "-c".into(),
        "if [ -f bug_a.txt ]; then rm bug_a.txt; elif [ -f bug_b.txt ]; then rm bug_b.txt; fi"
            .into(),
    ];
    let eng_r = make_engine(
        &dir_r.path().join("data"),
        &dir_r.path().join("etc"),
        make_registry("repair-repo", rcfg),
    );
    eng_r
        .land_submit(&LandSubmitArgs {
            repo: wt_r.to_string_lossy().into_owned(),
            task: Some("tr".into()),
            fixes_breaker: None,
            repair_of: None,
            intent_json: "{}".into(),
        })
        .unwrap();
    let out_r = eng_r.process_pending_submissions().unwrap();
    assert_eq!(out_r["repairs"], 1);
    assert_eq!(out_r["waves_landed"].as_array().unwrap().len(), 1);
    assert_eq!(out_r["waves_landed"][0]["repaired"], true);
    let eph_r = worktree_parent_for(&repo_r).unwrap().join(".ephemeral");
    if eph_r.exists() {
        assert_eq!(fs::read_dir(&eph_r).unwrap().count(), 0);
    }
}

#[test]
fn wt_gc_traverses_lineage_checks_open_fds_transitions_reclaiming_and_sweeps_ephemerals() {
    let dir = TempDir::new().unwrap();
    let repo_dir = dir.path().join("gc-hard");
    let targets_root = dir.path().join("build-targets");
    fs::create_dir_all(&targets_root).unwrap();
    std::env::set_var("LOCAL_CI_BUILD_TARGETS_DIR", &targets_root);
    init_repo(&repo_dir);

    let store = Store::open(&dir.path().join("local-ci.db")).unwrap();
    let reg = make_registry("gc-hard", base_repo(repo_dir.clone()));

    // 1. Create worktree A, submit sub1 -> then submit sub2 superseding sub1 -> land sub2!
    let wt_a = wt::create(
        &store,
        None,
        &reg,
        &WtNewArgs {
            slug: "pred-a".into(),
            repo: "gc-hard".into(),
            task: Some("t_lin".into()),
            base: None,
        },
    )
    .unwrap();
    let wt_a_path = PathBuf::from(wt_a["lease"]["worktree_path"].as_str().unwrap());
    let lease_a_id = wt_a["lease"]["lease_id"].as_str().unwrap().to_owned();
    fs::write(wt_a_path.join("v1.txt"), "v1\n").unwrap();
    git(&wt_a_path, &["add", "v1.txt"]);
    git(&wt_a_path, &["commit", "-m", "v1"]);

    let sub1 = land::submit(
        &store,
        None,
        &reg,
        &LandSubmitArgs {
            repo: wt_a_path.to_string_lossy().into_owned(),
            task: Some("t_lin".into()),
            fixes_breaker: None,
            repair_of: None,
            intent_json: "{}".into(),
        },
    )
    .unwrap()["submission"]["submission_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Create repair worktree B submitting sub2 with repair_of = sub1 (keeping wt_a at v1!).
    let wt_b = wt::create(
        &store,
        None,
        &reg,
        &WtNewArgs {
            slug: "repair-b".into(),
            repo: "gc-hard".into(),
            task: Some("t_lin_fix".into()),
            base: None,
        },
    )
    .unwrap();
    let wt_b_path = PathBuf::from(wt_b["lease"]["worktree_path"].as_str().unwrap());
    fs::write(wt_b_path.join("v2.txt"), "v2\n").unwrap();
    git(&wt_b_path, &["add", "v2.txt"]);
    git(&wt_b_path, &["commit", "-m", "v2 repair"]);
    let sha_b = git(&wt_b_path, &["rev-parse", "HEAD"]);

    store
        .transition_submission(&sub1, Plane1State::Quarantined, "needs repair", None, None)
        .unwrap();
    let sub2 = land::submit(
        &store,
        None,
        &reg,
        &LandSubmitArgs {
            repo: wt_b_path.to_string_lossy().into_owned(),
            task: Some("t_lin_fix".into()),
            fixes_breaker: None,
            repair_of: Some(sub1.clone()),
            intent_json: "{}".into(),
        },
    )
    .unwrap()["submission"]["submission_id"]
        .as_str()
        .unwrap()
        .to_owned();
    store
        .transition_submission(&sub2, Plane1State::Integrating, "", None, None)
        .unwrap();
    store
        .transition_submission(&sub2, Plane1State::Verifying, "", None, None)
        .unwrap();
    store
        .transition_submission(&sub2, Plane1State::Publishing, "", None, None)
        .unwrap();
    store
        .transition_submission(&sub2, Plane1State::Landed, "ok", Some(&sha_b), None)
        .unwrap();

    // 2. Open an FD inside wt_a from a child whose cwd is /tmp (NOT wt_a!), proving /proc/*/fd check
    // AND transition to LeaseState::Reclaiming!
    let fd_file = wt_a_path.join("v1.txt");
    let mut fd_holder = Command::new("/bin/sh")
        .args(["-c", &format!("exec 9<'{}'; sleep 30", fd_file.display())])
        .current_dir("/tmp")
        .spawn()
        .unwrap();
    let holder_pid = fd_holder.id();
    // Wait briefly so shell opens fd 9.
    std::thread::sleep(std::time::Duration::from_millis(120));

    // Also plant stale & live .ephemeral/* directories!
    let eph_root = worktree_parent_for(&repo_dir).unwrap().join(".ephemeral");
    fs::create_dir_all(eph_root.join("integrate-deadpid")).unwrap();
    fs::write(
        ephemeral_owner_file(&eph_root, "integrate-deadpid"),
        serde_json::to_vec(&EphemeralOwner {
            pid: 999_999_991,
            boot_id: current_boot_id(),
            kind: "integrate".into(),
            repo: "gc-hard".into(),
            created_ms: 1,
        })
        .unwrap(),
    )
    .unwrap();
    fs::create_dir_all(eph_root.join("repair-oldboot")).unwrap();
    fs::write(
        ephemeral_owner_file(&eph_root, "repair-oldboot"),
        serde_json::to_vec(&EphemeralOwner {
            pid: std::process::id(),
            boot_id: "00000000-0000-0000-0000-000000000000".into(),
            kind: "repair".into(),
            repo: "gc-hard".into(),
            created_ms: 1,
        })
        .unwrap(),
    )
    .unwrap();
    fs::create_dir_all(eph_root.join("integrate-live")).unwrap();
    fs::write(
        ephemeral_owner_file(&eph_root, "integrate-live"),
        serde_json::to_vec(&EphemeralOwner {
            pid: std::process::id(),
            boot_id: current_boot_id(),
            kind: "integrate".into(),
            repo: "gc-hard".into(),
            created_ms: 1,
        })
        .unwrap(),
    )
    .unwrap();

    let gc1 = wt::gc(
        &store,
        None,
        &reg,
        &WtGcArgs {
            repo: Some("gc-hard".into()),
            dry_run: false,
        },
    )
    .unwrap();

    // Both dead .ephemeral dirs swept unconditionally; live one preserved!
    assert!(!eph_root.join("integrate-deadpid").exists());
    assert!(!eph_root.join("repair-oldboot").exists());
    assert!(eph_root.join("integrate-live").exists());
    assert_eq!(gc1["swept_ephemerals"].as_array().unwrap().len(), 2);

    // Predecessor lease A was retained due to live /proc/*/fd holder AND transitioned to `reclaiming`!
    let ret_a = gc1["retained"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["lease_id"] == lease_a_id)
        .expect("expected pred-a in retained");
    assert_eq!(ret_a["reason"], "live_fd_holders");
    assert_eq!(ret_a["lease_state"], "reclaiming");
    assert!(ret_a["fd_pids"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p.as_u64() == Some(holder_pid as u64)));
    let lease_a_row = store
        .open_readonly()
        .unwrap()
        .list_leases(Some("gc-hard"))
        .unwrap()
        .into_iter()
        .find(|l| l.lease_id == lease_a_id)
        .unwrap();
    assert_eq!(lease_a_row.state, LeaseState::Reclaiming);

    // Kill FD holder -> next `wt gc` reaps predecessor lease A through its repair_of_id lineage!
    let _ = fd_holder.kill();
    let _ = fd_holder.wait();
    let gc2 = wt::gc(
        &store,
        None,
        &reg,
        &WtGcArgs {
            repo: Some("gc-hard".into()),
            dry_run: false,
        },
    )
    .unwrap();
    assert!(gc2["reaped"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v["lease_id"] == lease_a_id));
    assert!(!wt_a_path.exists());
    // Clean up our synthetic live marker.
    let _ = fs::remove_dir_all(eph_root.join("integrate-live"));
}
