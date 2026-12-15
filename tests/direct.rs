use serde_json::{json, Value};
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::process::{Command, Output};

const CHECK: &str = env!("CARGO_BIN_EXE_local-check");
const CI: &str = env!("CARGO_BIN_EXE_local-ci");

fn command(bin: &str) -> Command {
    let mut cmd = Command::new(bin);
    cmd.env_clear().env("PATH", "/usr/bin:/bin");
    if bin == CI {
        cmd.args(["direct", "--config", "/missing/registry"]);
    }
    cmd
}

fn result(output: &Output, code: i32) -> Value {
    assert_eq!(output.status.code(), Some(code), "{output:?}");
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["mode"], "direct");
    assert_eq!(value["signed"], false);
    assert_eq!(value["ok"], code == 0);
    assert_eq!(value["exit_code"], code);
    assert!(value.get("receipt").is_none());
    value
}

#[test]
fn both_commands_run_in_the_canonical_directory_without_home_or_registry() {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("project with spaces");
    fs::create_dir(&repo).unwrap();
    symlink(&repo, dir.path().join("link")).unwrap();
    for bin in [CHECK, CI] {
        let output = command(bin)
            .current_dir(dir.path())
            .args(["--repo", "link", "--json", "--", "pwd", "-P"])
            .output()
            .unwrap();
        let expected = repo.canonicalize().unwrap();
        assert_eq!(result(&output, 0)["repo"], json!(expected));
        assert_eq!(
            output.stderr,
            format!("{}\n", expected.display()).as_bytes()
        );
    }
}

#[test]
fn passes_literal_arguments_and_binary_output_through() {
    for bin in [CHECK, CI] {
        let output = command(bin)
            .args([
                "--",
                "printf",
                "<%s>",
                "--json",
                "--",
                "",
                "two words",
                "$(echo expanded)",
            ])
            .arg(OsStr::from_bytes(b"\xff"))
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            output.stdout,
            b"<--json><--><><two words><$(echo expanded)><\xff>"
        );
        assert!(output.stderr.is_empty());
    }
}

#[test]
fn reports_child_diagnostics_exit_code_and_signal() {
    for (script, code, signal) in [
        ("echo output; echo diagnostic >&2; exit 47", 47, Value::Null),
        ("kill -TERM $$", 143, json!(15)),
    ] {
        let output = command(CHECK)
            .args(["--json", "--", "sh", "-c", script])
            .output()
            .unwrap();
        let value = result(&output, code);
        assert_eq!(value["signal"], signal);
        assert!(value["error"].is_null());
        if code == 47 {
            assert_eq!(output.stderr, b"output\ndiagnostic\n");
        }
    }
}

#[test]
fn never_discovers_scripts_or_interprets_a_command_string() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("check");
    fs::write(&script, "#!/bin/sh\ntouch ran\n").unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
    for args in [vec!["--json"], vec!["--json", "--", "./check && true"]] {
        let output = command(CHECK)
            .current_dir(dir.path())
            .args(args)
            .output()
            .unwrap();
        let value = result(&output, 2);
        assert!(value["error"].is_string());
        assert!(!dir.path().join("ran").exists());
    }
    let output = command(CHECK)
        .current_dir(dir.path())
        .args(["--json", "--", "./check"])
        .output()
        .unwrap();
    result(&output, 0);
    assert!(dir.path().join("ran").exists());
}

#[test]
fn workflow_hash_and_order_explain_failures_in_an_unregistered_project() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("checks.toml");
    let plan = r#"
[[step]]
name = "prepare"
argv = ["touch", "two words"]
[[step]]
name = "test"
argv = ["test", "-e", "fixture"]
[[step]]
name = "package"
argv = ["touch", "done"]
"#;
    fs::write(&file, plan).unwrap();
    let run = |bin, code| {
        let output = command(bin)
            .arg("--repo")
            .arg(dir.path())
            .args(["--json", "--workflow", "checks.toml"])
            .output()
            .unwrap();
        result(&output, code)["workflow"].clone()
    };
    let first = run(CHECK, 1);
    assert_eq!(first["steps"][0]["status"], "passed");
    assert!(dir.path().join("two words").exists());
    assert_eq!(first["steps"][1]["exit_code"], 1);
    assert_eq!(first["steps"][2]["status"], "skipped");
    assert!(!dir.path().join("done").exists());
    fs::write(dir.path().join("fixture"), "").unwrap();
    let second = run(CI, 0);
    assert!(dir.path().join("done").exists());
    assert_eq!(second["workflow_sha256"], first["workflow_sha256"]);
    assert_eq!(second["steps"][2]["status"], "passed");
    fs::write(&file, plan.replace("prepare", "start")).unwrap();
    assert_ne!(run(CHECK, 0)["workflow_sha256"], first["workflow_sha256"]);
}

#[test]
fn invalid_workflow_never_runs_the_first_step() {
    let dir = tempfile::tempdir().unwrap();
    for tail in [
        r#"[[step]]
name="one"
argv=["true"]"#,
        r#"[[step]]
name="two"
argv=[]"#,
        r#"extra="unknown""#,
    ] {
        fs::write(
            dir.path().join("checks.toml"),
            format!("[[step]]\nname=\"one\"\nargv=[\"touch\",\"bad\"]\n{tail}"),
        )
        .unwrap();
        let output = command(CHECK)
            .current_dir(dir.path())
            .args(["--workflow", "checks.toml", "--json"])
            .output()
            .unwrap();
        result(&output, 2);
        assert!(!dir.path().join("bad").exists());
    }
}
