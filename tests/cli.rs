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
