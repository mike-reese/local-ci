use crate::config::MAIN;
use crate::engine::Selector;
use crate::receipt::Scope;
use serde_json::Value;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn best_effort_hook(targets: &[Selector], session: &str) -> Option<Value> {
    let hook = std::env::var_os("LOCAL_CI_POST_GREEN_HOOK").filter(|v| !v.is_empty())?;
    let mut cmd = Command::new("/usr/bin/timeout");
    if session != "default" {
        cmd.env("LOCAL_CI_SESSION", session);
    }
    let mut child = cmd
        .args(["-k", "1", "3"])
        .arg(hook)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = serde_json::to_writer(&mut stdin, targets);
        let _ = stdin.write_all(b"\n");
    }
    let result = child.wait_with_output().ok()?;
    if !result.status.success() {
        return None;
    }
    serde_json::from_slice(&result.stdout).ok()
}

pub fn post_green_lifecycle_sync(targets: &[Selector], session: &str) -> Option<String> {
    sync(targets, |landed| best_effort_hook(landed, session))
}

pub fn sync(
    targets: &[Selector],
    mut invoke: impl FnMut(&[Selector]) -> Option<Value>,
) -> Option<String> {
    let main: Vec<Selector> = targets
        .iter()
        .filter(|q| q.scope == Scope::Landed && q.git_ref == MAIN)
        .cloned()
        .collect();
    if main.is_empty() {
        return None;
    }
    let response = invoke(&main)?;
    response
        .get("reminder")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn resolve_in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .filter(|dir| !dir.as_os_str().is_empty())
        .map(|dir| dir.join(name))
        .find(|candidate| {
            std::fs::metadata(candidate)
                .is_ok_and(|meta| meta.is_file() && (meta.permissions().mode() & 0o111 != 0))
        })
}

pub fn trigger_post_merge_scratch_gc(target: &Selector) -> bool {
    if target.scope != Scope::Landed || target.git_ref != MAIN {
        return false;
    }
    if std::env::var("LOCAL_CI_SKIP_POST_MERGE_GC")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
    {
        return false;
    }
    let unit = std::env::var("LOCAL_CI_POST_MERGE_GC_UNIT")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "local-ci-scratch-gc.service".to_owned());
    let Some(systemctl) = resolve_in_path("systemctl") else {
        return false;
    };
    Command::new("/usr/bin/timeout")
        .args(["-k", "1", "3"])
        .arg(systemctl)
        .args(["--user", "start", "--no-block", &unit])
        .stdin(Stdio::null())
        .output()
        .is_ok_and(|output| output.status.success())
}
