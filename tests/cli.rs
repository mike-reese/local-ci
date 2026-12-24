use serde_json::{json, Value};
use std::io::Write;
use std::process::{Command, Stdio};

fn invoke(bin: &str, args: &[&str], input: Option<Value>) -> (bool, Value) {
    let dir = tempfile::tempdir().unwrap();
    let mut process = Command::new(bin)
        .env_clear()
        .env("HOME", dir.path())
        .env("PATH", "/usr/bin:/bin")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(data) = input {
        writeln!(process.stdin.take().unwrap(), "{data}").unwrap();
    }
    let output = process.wait_with_output().unwrap();
    (
        output.status.success(),
        serde_json::from_slice(&output.stdout).unwrap(),
    )
}

#[test]
fn idle_hooks_in_both_binaries_work_without_config_or_daemon() {
    for bin in [
        env!("CARGO_BIN_EXE_local-ci"),
        env!("CARGO_BIN_EXE_ci-guard"),
    ] {
        for hook in ["hook-post-tool", "hook-stop"] {
            let input = json!({
                "conversationId": "ci-check",
                "terminationReason": "NO_TOOL_CALL",
                "fullyIdle": true,
                "toolName": "read_file"
            });
            assert_eq!(invoke(bin, &[hook], Some(input)), (true, json!({})));
        }
    }
}

#[test]
fn missing_registry_and_unauthorized_entrypoints_fail_closed() {
    for args in [
        vec!["--json", "status"],
        vec!["--json", "preflight"],
        vec!["--json", "daemon"],
        vec!["--json", "worker", "0"],
    ] {
        let (ok, value) = invoke(env!("CARGO_BIN_EXE_local-ci"), &args, None);
        assert!(!ok);
        assert!(value["error"].is_string());
    }
}

#[test]
fn preflight_rejects_client_path_overrides() {
    for flag in ["--config", "--state-dir"] {
        let (ok, response) = invoke(
            env!("CARGO_BIN_EXE_local-ci"),
            &["preflight", "--json", flag, "/unused"],
            None,
        );
        assert!(!ok);
        assert_eq!(
            response["error"],
            "preflight checks the installed configuration and state only"
        );
    }
}

#[test]
fn registration_migrates_legacy_settings_without_widening_network_permissions() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    let config = root.join("repos.toml");
    for name in ["app", "peer"] {
        let path = root.join(name);
        std::fs::create_dir(&path).unwrap();
        for args in [
            &["init", "-q", "--initial-branch=main"][..],
            &[
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                "initial",
            ],
        ] {
            assert!(Command::new("/usr/bin/git")
                .current_dir(&path)
                .env_clear()
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .args(args)
                .status()
                .unwrap()
                .success());
        }
    }
    let register = || {
        invoke(
            env!("CARGO_BIN_EXE_local-ci"),
            &[
                "--json",
                "--config",
                config.to_str().unwrap(),
                "register-repo",
                "--source-root",
                root.to_str().unwrap(),
                "--repo",
                "peer",
                "--path",
                root.join("peer").to_str().unwrap(),
                "--",
                "true",
            ],
            None,
        )
    };
    let original = format!(
        r#"broker_socket = "/run/unused.sock"
[repos.app]
path = {:?}
check = ["true"]
threads = 1
memory_mib = 512
network_fetch = ["/usr/bin/true", "--locked"]
"#,
        root.join("app")
    );
    std::fs::write(&config, &original).unwrap();
    let (ok, result) = register();
    assert!(ok, "{result}");
    let repos = &result["config"]["repos"];
    assert_eq!(
        repos["app"]["network_fetch"],
        json!(["/usr/bin/true", "--locked"])
    );
    assert!(repos["peer"].get("network_fetch").is_none());
    let migrated = std::fs::read_to_string(&config).unwrap();
    for key in ["broker_socket", "threads", "memory_mib"] {
        assert!(!migrated.contains(key));
    }
    assert_eq!(register(), (true, result));
    assert_eq!(std::fs::read_to_string(&config).unwrap(), migrated);
    let global = format!("network_fetch = [\"/usr/bin/true\"]\n{original}");
    std::fs::write(&config, &global).unwrap();
    assert!(!register().0);
    assert_eq!(std::fs::read_to_string(&config).unwrap(), global);
}

#[test]
fn rootless_user_mode_daemon_client_roundtrip_and_gc_flags() {
    use std::io::{BufRead, BufReader};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    let bin = env!("CARGO_BIN_EXE_local-ci");
    let base_dir = PathBuf::from(bin).parent().unwrap().to_path_buf();
    let scratch = tempfile::tempdir_in(&base_dir).unwrap();
    let root = scratch.path().canonicalize().unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();

    let etc = root.join("etc");
    let data = root.join("data");
    let src_root = root.join("src");
    let app = src_root.join("app");
    let socket = root.join("local-ci.sock");

    for dir in [
        &etc,
        &data,
        &data.join("jobs"),
        &data.join("mirrors"),
        &data.join("receipts"),
        &data.join("cache"),
        &data.join("cache/targets"),
        &data.join("cache/dependencies/cargo/registry/index"),
        &data.join("cache/dependencies/cargo/registry/cache"),
        &src_root,
        &app,
    ] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    std::fs::write(
        data.join("cache/dependencies/cargo/registry/index/seed"),
        "seed",
    )
    .unwrap();
    std::fs::write(
        data.join("cache/dependencies/cargo/registry/cache/seed"),
        "seed",
    )
    .unwrap();

    // Create a real git repository with 2 commits on main.
    let git = |args: &[&str]| -> String {
        let out = Command::new("/usr/bin/git")
            .current_dir(&app)
            .env_clear()
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    git(&["init", "-q", "--initial-branch=main"]);
    git(&[
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "commit",
        "-q",
        "--allow-empty",
        "-m",
        "c1",
    ]);
    let before = git(&["rev-parse", "HEAD"]);
    git(&[
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "commit",
        "-q",
        "--allow-empty",
        "-m",
        "c2",
    ]);
    let after = git(&["rev-parse", "HEAD"]);

    let repos_toml = format!(
        "source_root = {:?}\n\n[repos.app]\npath = {:?}\ncheck = [\"true\"]\n",
        src_root, app
    );
    std::fs::write(etc.join("repos.toml"), repos_toml).unwrap();
    std::fs::set_permissions(
        etc.join("repos.toml"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();

    let run_cli = |args: &[&str]| -> (bool, Value) {
        let out = Command::new(bin)
            .env_clear()
            .env("HOME", &root)
            .env("PATH", "/usr/bin:/bin")
            .env("LOCAL_CI_DATA_DIR", &data)
            .env("LOCAL_CI_ETC_DIR", &etc)
            .env("LOCAL_CI_SOCKET", &socket)
            .env("LOCAL_CI_BIN", bin)
            .args(args)
            .output()
            .unwrap();
        let parsed: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "invalid json for {:?}: {e}; stdout={:?} stderr={:?}",
                args,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
        });
        (out.status.success(), parsed)
    };

    // 1. init-key creates 0600 key + 0644 pub and refuses overwrite.
    let (ok, init_out) = run_cli(&["--json", "init-key", "--etc", etc.to_str().unwrap()]);
    assert!(ok, "{init_out}");
    assert_eq!(init_out["ok"], true);
    assert_eq!(
        std::fs::metadata(etc.join("ci-signer.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::metadata(etc.join("ci-signer.pub"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
    let (ok_second, _) = run_cli(&["--json", "init-key", "--etc", etc.to_str().unwrap()]);
    assert!(!ok_second, "second init-key must refuse to overwrite");

    // 2. preflight passes in user mode.
    let (ok, pf) = run_cli(&["--json", "preflight"]);
    assert!(ok, "{pf}");
    assert_eq!(pf["ok"], true);
    assert_eq!(pf["repositories"], 1);

    // 3. Start user-mode daemon bound to tempdir socket.
    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut daemon = ChildGuard(
        Command::new(bin)
            .env_clear()
            .env("HOME", &root)
            .env("PATH", "/usr/bin:/bin")
            .env("LOCAL_CI_DATA_DIR", &data)
            .env("LOCAL_CI_ETC_DIR", &etc)
            .env("LOCAL_CI_BIN", bin)
            .args(["daemon", "--socket", socket.to_str().unwrap()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );

    let deadline = Instant::now() + Duration::from_secs(15);
    while !socket.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(25));
    }
    if !socket.exists() {
        let _ = daemon.0.kill();
        let status = daemon.0.wait().unwrap();
        let mut stderr = String::new();
        if let Some(mut s) = daemon.0.stderr.take() {
            let _ = std::io::Read::read_to_string(&mut s, &mut stderr);
        }
        panic!("user-mode daemon did not create socket: status={status:?} stderr={stderr}");
    }
    assert_eq!(
        std::fs::metadata(&socket).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // 4. Client doctor roundtrip over user-mode socket.
    let (ok, doc) = run_cli(&["--json", "doctor", "--repo", "app"]);
    assert!(ok, "{doc}");
    assert_eq!(doc["app"]["ok"], true);
    assert_eq!(doc["app"]["sha"], after);

    // 5. User-mode owner can bootstrap_main over the socket (allowed in TrustMode::User).
    {
        let mut stream = UnixStream::connect(&socket).unwrap();
        let req = json!({
            "op": "bootstrap_main",
            "repo": "app",
            "before": before,
            "after": after,
        });
        writeln!(stream, "{req}").unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        let ack: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(ack["repo"], "app", "bootstrap_main failed: {ack}");
        assert_eq!(ack["job_id"], 1);
    }

    // 6. gc --all --max-total-bytes --keep-newest-per-repo --dry-run --json works cleanly.
    let (ok, gc_out) = run_cli(&[
        "--json",
        "gc",
        "--all",
        "--max-total-bytes",
        "64424509440",
        "--keep-newest-per-repo",
        "1",
        "--dry-run",
    ]);
    assert!(ok, "{gc_out}");
    assert_eq!(gc_out["dry_run"], true);
    assert_eq!(gc_out["max_total_bytes"], 64_424_509_440u64);
    assert_eq!(gc_out["keep_newest_per_repo"], 1);

    drop(daemon);
}
