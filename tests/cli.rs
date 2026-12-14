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
        vec!["--json", "daemon"],
        vec!["--json", "worker", "0"],
    ] {
        let (ok, value) = invoke(env!("CARGO_BIN_EXE_local-ci"), &args, None);
        assert!(!ok);
        assert!(value["error"].is_string());
    }
}
