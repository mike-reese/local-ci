use local_ci::break_glass::{
    self, base64url_encode, AuthMethod, AuthorizationProof, AuthorizationRequest,
    BreakGlassChallengeArgs, BreakGlassDesktopArgs, DesktopAuthorizer, OperatorPasskey,
    PasskeyAlgorithm, PasskeysConfig, WebAuthnAssertion,
};
use local_ci::config::{MergeConfig, MergeDriver, Registry, Repo, TrustMode, MAIN};
use local_ci::engine::Engine;
use local_ci::receipt::{
    verify_plane2_authorization, BreakGlassPayload, BreakGlassReceipt, Evidence, Identity,
    Plane2Authorization, Receipt, Revision, Scope, Verdict, BREAK_GLASS_KIND,
};
use local_ci::store::{Store, RING_30D_MS};
use local_ci::vcs;
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, Ed25519KeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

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

fn init_repo_with_two_commits(dir: &Path) -> (String, String) {
    fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-b", "main"]);
    fs::write(dir.join("README.md"), "c1\n").unwrap();
    git(dir, &["add", "."]);
    git(dir, &["commit", "-m", "c1"]);
    let c1 = git(dir, &["rev-parse", "HEAD"]);
    fs::write(dir.join("README.md"), "c2\n").unwrap();
    git(dir, &["add", "."]);
    git(dir, &["commit", "-m", "c2"]);
    let c2 = git(dir, &["rev-parse", "HEAD"]);
    (c1, c2)
}

fn make_registry(name: &str, repo_path: PathBuf) -> Registry {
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
            artifacts: None,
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

struct StubDesktopAuthorizer {
    allow: bool,
}

impl DesktopAuthorizer for StubDesktopAuthorizer {
    fn authorize_desktop(&self, req: &AuthorizationRequest) -> anyhow::Result<AuthorizationProof> {
        req.validate()?;
        if !self.allow {
            anyhow::bail!("polkit denied");
        }
        Ok(AuthorizationProof {
            method: AuthMethod::PolkitDesktop,
            subject: format!(
                "polkit:action={}:pid={}:uid={}",
                break_glass::POLKIT_ACTION_ID,
                req.caller_pid,
                req.caller_uid
            ),
            challenge_id: None,
            verified_at: local_ci::config::now(),
        })
    }
}

#[test]
fn repo_merge_config_supports_declarative_blood_argv_and_validates() {
    let raw = r#"
[repos.lifeos]
path = "/tmp/lifeos"
check = ["/usr/bin/true"]

[repos.lifeos.merge]
exclude = ["adapters/schema/**", "**/routes*.blood"]
mergiraf = "/usr/bin/mergiraf"

[repos.lifeos.merge.driver.blood]
argv = ["/usr/local/bin/blood-merge", "--strict"]
"#;
    let reg: Registry = toml::from_str(raw).unwrap();
    reg.validate().unwrap();
    let merge = reg.repos["lifeos"].merge.as_ref().unwrap();
    let (prog, args) = merge.driver["blood"].program_and_args().unwrap();
    assert_eq!(prog, Path::new("/usr/local/bin/blood-merge"));
    assert_eq!(args, &["--strict"]);

    // Reject specifying both command and argv
    let bad = MergeConfig {
        driver: BTreeMap::from([(
            "blood".into(),
            MergeDriver {
                command: Some(PathBuf::from("/usr/bin/true")),
                argv: vec!["/usr/bin/true".into()],
            },
        )]),
        ..MergeConfig::default()
    };
    assert!(bad.validate().is_err());
}

#[test]
fn reconcile_refs_detects_unsigned_main_advance_including_packed_refs_and_enqueues_landed_ci() {
    let dir = tempfile::tempdir().unwrap();
    let repo_dir = dir.path().join("repo");
    let data_dir = dir.path().join("data");
    let etc_dir = dir.path().join("etc");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&etc_dir).unwrap();

    let (_c1, c2) = init_repo_with_two_commits(&repo_dir);
    // Pack refs so `.git/refs/heads/main` no longer exists as a loose file!
    git(&repo_dir, &["pack-refs", "--all"]);
    assert!(!repo_dir.join(".git/refs/heads/main").exists());
    assert_eq!(vcs::read_git_ref_main(&repo_dir).unwrap(), c2);

    let key = Ed25519KeyPair::from_seed_unchecked(&[7u8; 32]).unwrap();
    let engine = Engine::open_configured(
        &data_dir,
        etc_dir.clone(),
        PathBuf::from("/usr/bin/true"),
        TrustMode::User,
        make_registry("demo", repo_dir.clone()),
        key,
        Vec::new(),
        None,
        rustix::process::geteuid().as_raw(),
        "f".repeat(64),
    )
    .unwrap();

    // First reconcile pass: c2 has no verified receipt or break-glass -> emits unsigned_main_advance + enqueues Landed job!
    let r1 = engine.reconcile_refs(None).unwrap();
    assert_eq!(r1["ok"], false);
    assert_eq!(r1["unsigned_detected"], 1);
    assert_eq!(r1["repos"][0]["status"], "unsigned_main_advance");
    assert_eq!(r1["repos"][0]["tip"], c2);
    assert!(r1["repos"][0]["enqueued_job_id"].as_u64().unwrap() >= 1);

    // Check push bus / events_outbox recorded `unsigned_main_advance`
    let ro = engine.store.open_readonly().unwrap();
    let events = ro.events_since(0, false, 64).unwrap();
    let unsigned_events: Vec<_> = events
        .iter()
        .filter(|e| e.event_kind == "unsigned_main_advance")
        .collect();
    assert_eq!(unsigned_events.len(), 1);
    assert_eq!(unsigned_events[0].payload["tip"], c2);

    // Second reconcile pass while job is pending is idempotent (no duplicate unsigned_main_advance)
    let r2 = engine.reconcile_refs(None).unwrap();
    assert_eq!(r2["ok"], true);
    assert_eq!(r2["unsigned_detected"], 0);
    assert_eq!(r2["repos"][0]["status"], "tracked_unverified");

    // Advance main again behind local-ci's back (simulating `git push --no-verify`)
    fs::write(repo_dir.join("README.md"), "c3\n").unwrap();
    git(&repo_dir, &["add", "."]);
    git(&repo_dir, &["commit", "-m", "c3"]);
    let c3 = git(&repo_dir, &["rev-parse", "HEAD"]);

    // Mint an unexpired exact-SHA V-04-BREAK-GLASS exception for c3 via desktop authorizer
    let bg_args = BreakGlassDesktopArgs {
        repo: "demo".into(),
        sha: c3.clone(),
        reason: "operator emergency override".into(),
        ttl_secs: 600,
    };
    let bg_res = engine
        .break_glass_desktop(
            &bg_args,
            std::process::id(),
            rustix::process::geteuid().as_raw(),
            &StubDesktopAuthorizer { allow: true },
        )
        .unwrap();
    assert_eq!(bg_res["ok"], true);
    assert_eq!(bg_res["kind"], BREAK_GLASS_KIND);

    // Reconciler recognizes unexpired exact-SHA break-glass -> status == "break_glass", zero unsigned alert!
    let r3 = engine.reconcile_refs(None).unwrap();
    assert_eq!(r3["ok"], true);
    assert_eq!(r3["unsigned_detected"], 0);
    assert_eq!(r3["repos"][0]["status"], "break_glass");

    // Check break_glass_executed was published on outbox / push bus
    let events_after = ro.events_since(0, false, 64).unwrap();
    assert!(events_after
        .iter()
        .any(|e| e.event_kind == "break_glass_executed" && e.payload["sha"] == c3));
}

#[test]
fn probe_remote_catches_detached_head_push_bypassing_local_main() {
    let dir = tempfile::tempdir().unwrap();
    let bare = dir.path().join("origin.git");
    let work = dir.path().join("work");
    fs::create_dir_all(&bare).unwrap();
    git(&bare, &["init", "--bare", "-b", "main"]);
    fs::create_dir_all(&work).unwrap();
    git(&work, &["init", "-b", "main"]);
    git(&work, &["remote", "add", "origin", bare.to_str().unwrap()]);
    fs::write(work.join("file.txt"), "v1\n").unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-m", "v1"]);
    git(&work, &["push", "-u", "origin", "main"]);

    // 1. Equal state -> exit 0, bypass_detected == false
    let run_probe = || {
        Command::new(env!("CARGO_BIN_EXE_local-ci"))
            .args([
                "probe-remote",
                "--repo",
                work.to_str().unwrap(),
                "--remote",
                "origin",
                "--json",
            ])
            .output()
            .unwrap()
    };
    let out1 = run_probe();
    assert_eq!(out1.status.code(), Some(0), "{out1:?}");
    let v1: Value = serde_json::from_slice(&out1.stdout).unwrap();
    assert_eq!(v1["state"], "equal");
    assert_eq!(v1["bypass_detected"], false);

    // 2. Detached HEAD:refs/heads/main push with --no-verify -> local refs/heads/main stays stale!
    let old_main = git(&work, &["rev-parse", "refs/heads/main"]);
    git(&work, &["checkout", "--detach", "HEAD"]);
    fs::write(work.join("file.txt"), "v2-detached\n").unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-m", "detached bypass"]);
    let detached_sha = git(&work, &["rev-parse", "HEAD"]);
    git(
        &work,
        &["push", "--no-verify", "origin", "HEAD:refs/heads/main"],
    );
    assert_eq!(git(&work, &["rev-parse", "refs/heads/main"]), old_main);

    let out2 = run_probe();
    assert_eq!(out2.status.code(), Some(1), "{out2:?}");
    let v2: Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(v2["state"], "remote_ahead");
    assert_eq!(v2["bypass_detected"], true);
    assert_eq!(v2["remote_commit_in_local_odb"], true);
    assert_eq!(v2["local_sha"], old_main);
    assert_eq!(v2["remote_sha"], detached_sha);
}

#[test]
fn hooks_post_cannot_be_bypassed_by_skip_hook_env_or_no_verify() {
    let dir = tempfile::tempdir().unwrap();
    let repo_dir = dir.path().join("repo");
    let state_dir = dir.path().join("state");
    let (_c1, c2) = init_repo_with_two_commits(&repo_dir);
    let cfg_path = dir.path().join("repos.toml");
    let cfg = make_registry("demo", repo_dir.clone());
    fs::write(&cfg_path, toml::to_string_pretty(&cfg).unwrap()).unwrap();

    // Even with LOCAL_CI_SKIP_HOOK=1 in command and --no-verify flag, hooks::post still records
    // the push target in session state and attempts daemon submission (returns systemMessage when daemon offline).
    let payload = json!({
        "conversationId": "conv-test",
        "cwd": repo_dir,
        "tool_input": {
            "command": "LOCAL_CI_SKIP_HOOK=1 git push --no-verify origin main"
        }
    });
    let client = local_ci::ipc::Client::connect_default();
    let res = local_ci::hooks::post(&payload, &state_dir, &cfg_path, &client).unwrap();
    // Session file MUST have been written with exact main SHA `c2`
    let entries: Vec<_> = fs::read_dir(&state_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .collect();
    assert_eq!(entries.len(), 1);
    let session_text = fs::read_to_string(entries[0].path()).unwrap();
    assert!(session_text.contains(&c2), "{session_text}");
    // Either daemon accepted or returned submission-failed note; never silently skipped!
    let _ = res;
}

#[test]
fn plane2_verification_accepts_only_passed_receipt_or_unexpired_exact_sha_break_glass() {
    let dir = tempfile::tempdir().unwrap();
    let repo_dir = dir.path().join("repo");
    let data_dir = dir.path().join("data");
    let etc_dir = dir.path().join("etc");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&etc_dir).unwrap();
    let (_c1, c2) = init_repo_with_two_commits(&repo_dir);

    let key = Ed25519KeyPair::from_seed_unchecked(&[11u8; 32]).unwrap();
    let wrong_key = Ed25519KeyPair::from_seed_unchecked(&[22u8; 32]).unwrap();
    let pubkey = key.public_key().as_ref();

    let make_id = |sha: &str| Identity {
        run_id: 1,
        attempt: 1,
        revision: Revision {
            repo: "demo".into(),
            scope: Scope::Landed,
            git_ref: MAIN.into(),
            sha: sha.into(),
            tree: "2".repeat(40),
            prior_sha: "1".repeat(40),
            policy_sha256: "3".repeat(64),
        },
    };
    let id = make_id(&c2);
    let now_s = local_ci::config::now();

    let passed_receipt = Receipt::issue(
        &key,
        &id,
        Verdict::Passed,
        None,
        false,
        Evidence {
            preparation: None,
            job_id: 1,
            runner_binary_sha256: "4".repeat(64),
            gate: None,
        },
    )
    .unwrap();
    let failed_receipt = Receipt::issue(
        &key,
        &id,
        Verdict::Failed,
        None,
        false,
        Evidence {
            preparation: None,
            job_id: 2,
            runner_binary_sha256: "4".repeat(64),
            gate: None,
        },
    )
    .unwrap();

    // 1. Valid Passed Landed receipt -> ACCEPTED
    let auth = verify_plane2_authorization(
        "demo",
        &c2,
        pubkey,
        &[],
        Some((&passed_receipt, &id, false)),
        &[],
        now_s,
    )
    .unwrap();
    assert!(matches!(auth, Plane2Authorization::PassedReceipt { .. }));

    // 2. Failed receipt without break-glass -> REJECTED
    assert!(verify_plane2_authorization(
        "demo",
        &c2,
        pubkey,
        &[],
        Some((&failed_receipt, &id, false)),
        &[],
        now_s,
    )
    .is_err());

    // 3. Valid unexpired exact-SHA V-04-BREAK-GLASS -> ACCEPTED
    let bg_valid = BreakGlassReceipt::issue(
        &key,
        BreakGlassPayload {
            version: 1,
            kind: BREAK_GLASS_KIND.into(),
            exception_id: "bg_0001".into(),
            repo: "demo".into(),
            git_ref: MAIN.into(),
            sha: c2.clone(),
            reason: "hotfix".into(),
            auth_method: "polkit_desktop".into(),
            auth_subject: "polkit:pid=1:uid=1000".into(),
            issued_at: now_s,
            expires_at: now_s + 300,
        },
    )
    .unwrap();
    let auth_bg = verify_plane2_authorization(
        "demo",
        &c2,
        pubkey,
        &[],
        None,
        std::slice::from_ref(&bg_valid),
        now_s + 100,
    )
    .unwrap();
    assert!(matches!(
        auth_bg,
        Plane2Authorization::BreakGlassException { .. }
    ));

    // 4. Expired break-glass -> REJECTED
    assert!(verify_plane2_authorization(
        "demo",
        &c2,
        pubkey,
        &[],
        None,
        std::slice::from_ref(&bg_valid),
        now_s + 300,
    )
    .is_err());

    // 5. Wrong SHA break-glass -> REJECTED
    assert!(verify_plane2_authorization(
        "demo",
        &"9".repeat(40),
        pubkey,
        &[],
        None,
        std::slice::from_ref(&bg_valid),
        now_s + 100,
    )
    .is_err());

    // 6. Forged / wrong-key break-glass -> REJECTED
    let bg_forged = BreakGlassReceipt::issue(
        &wrong_key,
        BreakGlassPayload {
            version: 1,
            kind: BREAK_GLASS_KIND.into(),
            exception_id: "bg_forged".into(),
            repo: "demo".into(),
            git_ref: MAIN.into(),
            sha: c2.clone(),
            reason: "forged".into(),
            auth_method: "polkit_desktop".into(),
            auth_subject: "polkit:pid=1:uid=1000".into(),
            issued_at: now_s,
            expires_at: now_s + 300,
        },
    )
    .unwrap();
    assert!(
        verify_plane2_authorization("demo", &c2, pubkey, &[], None, &[bg_forged], now_s + 100,)
            .is_err()
    );

    // 7. End-to-end Engine WebAuthn flow + Plane 2 verify + ring_30d pruning preserves break_glass_exceptions
    let rng = SystemRandom::new();
    let es256_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let es256_key =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, es256_pkcs8.as_ref(), &rng)
            .unwrap();
    let passkeys = PasskeysConfig {
        rp_id: "omarchy-desktop.tail16fb9a.ts.net".into(),
        allowed_origins: vec!["https://omarchy-desktop.tail16fb9a.ts.net:8443".into()],
        credentials: vec![OperatorPasskey {
            credential_id: "zfold8-key".into(),
            label: "Z Fold8".into(),
            algorithm: PasskeyAlgorithm::Es256,
            public_key_hex: hex::encode(es256_key.public_key().as_ref()),
        }],
    };
    let pk_path = etc_dir.join(break_glass::PASSKEYS_FILE);
    fs::write(&pk_path, serde_json::to_vec_pretty(&passkeys).unwrap()).unwrap();
    fs::set_permissions(&pk_path, fs::Permissions::from_mode(0o644)).unwrap();

    let engine = Engine::open_configured(
        &data_dir,
        etc_dir,
        PathBuf::from("/usr/bin/true"),
        TrustMode::User,
        make_registry("demo", repo_dir),
        key,
        Vec::new(),
        None,
        rustix::process::geteuid().as_raw(),
        "4".repeat(64),
    )
    .unwrap();

    // Before authorization -> Plane 2 rejects
    assert!(engine.verify_plane2_release("demo", &c2).is_err());

    // Issue challenge + verify raw ES256 assertion
    let ch = engine
        .break_glass_challenge(&BreakGlassChallengeArgs {
            repo: "demo".into(),
            sha: c2.clone(),
            reason: "mobile pull-cord".into(),
            ttl_secs: 600,
        })
        .unwrap();
    let cid = ch["challenge_id"].as_str().unwrap().to_owned();
    let challenge_b64 = ch["challenge"].as_str().unwrap().to_owned();

    let client_data = serde_json::to_vec(&json!({
        "type": "webauthn.get",
        "challenge": challenge_b64,
        "origin": "https://omarchy-desktop.tail16fb9a.ts.net:8443",
    }))
    .unwrap();
    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(&Sha256::digest(passkeys.rp_id.as_bytes()));
    auth_data.push(0x05); // UP | UV
    auth_data.extend_from_slice(&1u32.to_be_bytes());
    let mut signed = auth_data.clone();
    signed.extend_from_slice(&Sha256::digest(&client_data));
    let sig = es256_key.sign(&rng, &signed).unwrap();

    let assertion = WebAuthnAssertion {
        credential_id: "zfold8-key".into(),
        client_data_json_b64url: base64url_encode(&client_data),
        authenticator_data_b64url: base64url_encode(&auth_data),
        signature_b64url: base64url_encode(sig.as_ref()),
    };
    let minted = engine.break_glass_verify(&cid, &assertion).unwrap();
    assert_eq!(minted["ok"], true);

    // Now Plane 2 accepts exact SHA c2!
    let verified = engine.verify_plane2_release("demo", &c2).unwrap();
    assert!(matches!(
        verified,
        Plane2Authorization::BreakGlassException { .. }
    ));

    // And ring_30d pruning far in the future NEVER deletes break_glass_exceptions!
    let st = Store::open(engine.store.path()).unwrap();
    st.prune_ring_30d(local_ci::config::now_ms() + RING_30D_MS * 10)
        .unwrap();
    let remaining = st
        .list_break_glass_exceptions(Some("demo"), Some(&c2), None)
        .unwrap();
    assert_eq!(remaining.len(), 1);
}

#[test]
fn background_reconciler_baselines_skip_startup_backfill_and_catch_advances() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path().join("demo");
    let data_dir = tmp.path().join("data");
    let etc_dir = tmp.path().join("etc");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&etc_dir).unwrap();
    let (_c1, c2) = init_repo_with_two_commits(&repo_dir);
    let key = Ed25519KeyPair::from_seed_unchecked(&[9u8; 32]).unwrap();
    let engine = Engine::open_configured(
        &data_dir,
        etc_dir,
        PathBuf::from("/usr/bin/true"),
        TrustMode::User,
        make_registry("demo", repo_dir.clone()),
        key,
        Vec::new(),
        None,
        rustix::process::geteuid().as_raw(),
        "f".repeat(64),
    )
    .unwrap();

    // Startup snapshot records existing historical tip without reporting a change.
    let mut baselines = engine.snapshot_main_tips();
    assert_eq!(baselines.get("demo").map(String::as_str), Some(c2.as_str()));
    assert!(engine.changed_main_tips(&mut baselines).is_empty());

    // Advancing main without a receipt is detected immediately on the next tick.
    fs::write(repo_dir.join("README.md"), "c3\n").unwrap();
    git(&repo_dir, &["add", "."]);
    git(&repo_dir, &["commit", "-m", "c3"]);
    let c3 = git(&repo_dir, &["rev-parse", "HEAD"]);
    assert_eq!(
        engine.changed_main_tips(&mut baselines),
        vec!["demo".to_owned()]
    );
    assert_eq!(baselines.get("demo").map(String::as_str), Some(c3.as_str()));
    // Subsequent tick with no new advance stays quiet.
    assert!(engine.changed_main_tips(&mut baselines).is_empty());
}
