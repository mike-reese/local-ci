use super::Check;
use anyhow::{ensure, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::ExitStatus;
use std::time::Instant;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Workflow {
    step: Vec<Step>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    name: String,
    argv: Vec<String>,
}

impl Workflow {
    fn parse(source: &str) -> Result<Self> {
        let plan: Self = toml::from_str(source).context("invalid check workflow")?;
        ensure!(!plan.step.is_empty(), "workflow requires at least one step");
        let mut names = BTreeSet::new();
        for step in &plan.step {
            let name = step.name.trim();
            ensure!(
                !name.is_empty() && !name.contains(char::is_control) && names.insert(name),
                "step names must be unique, nonempty and printable"
            );
            ensure!(
                step.argv.first().is_some_and(|cmd| !cmd.trim().is_empty())
                    && step.argv.iter().all(|arg| !arg.contains('\0')),
                "invalid arguments in step {name:?}"
            );
        }
        Ok(plan)
    }
}

pub(super) fn run(
    check: &Check,
    file: &Path,
    json: bool,
    report: &mut Value,
) -> Result<ExitStatus> {
    let path = check.repo.join(file);
    let input = fs::read_to_string(&path)
        .with_context(|| format!("cannot read workflow {}", path.display()))?;
    let plan = Workflow::parse(&input)?;
    report["workflow_sha256"] = json!(hex::encode(Sha256::digest(input.as_bytes())));
    let mut results: Vec<_> = plan
        .step
        .iter()
        .map(|s| json!({"name":s.name,"status":"skipped"}))
        .collect();
    let mut last = None;
    for (step, result) in plan.step.into_iter().zip(&mut results) {
        if !json {
            eprintln!("Running {}", step.name);
        }
        let start = Instant::now();
        let args = step
            .argv
            .into_iter()
            .map(OsString::from)
            .collect::<Vec<_>>();
        let outcome = check
            .execute(&args, json)
            .with_context(|| format!("could not start step {:?}", step.name));
        result["duration_ms"] = json!(start.elapsed().as_millis());
        if let Ok(status) = &outcome {
            result["status"] = json!(if status.success() { "passed" } else { "failed" });
            result["exit_code"] = json!(status.code());
            result["signal"] = json!(status.signal());
        } else {
            result["status"] = json!("error");
        }
        let done = !outcome.as_ref().is_ok_and(|s| s.success());
        last = Some(outcome);
        if done {
            break;
        }
    }
    report["steps"] = Value::Array(results);
    last.context("expected a workflow step")?
}
