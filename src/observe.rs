use crate::config::{read_json, slug, Repo, MAIN};
use crate::engine::{Proof, Selector, State};
use crate::ipc::Client;
use crate::receipt::{lower_hex, Scope};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::PathBuf;

#[derive(clap::Args)]
pub struct Observe {
    #[command(flatten)]
    pub target: crate::Target,
    #[arg(long, value_parser = ["push", "pull_request"])]
    pub event: Option<String>,
    #[arg(long, requires = "workflow_path")]
    workflow_id: Option<u64>,
    #[arg(long, requires = "workflow_id")]
    workflow_path: Option<String>,
    #[arg(long)]
    run_id: u64,
    #[arg(long)]
    attempt: u32,
    #[arg(long)]
    require_job: Vec<String>,
    #[arg(long)]
    allow_skip: Vec<String>,
    #[arg(long)]
    batch: Option<PathBuf>,
}

#[derive(Deserialize)]
pub struct Batch {
    state: String,
    pr_url: String,
    projection: Projection,
    tasks: Vec<Task>,
}

#[derive(Deserialize)]
struct Projection {
    version: u32,
    boundary: String,
    manifest: Manifest,
}

#[derive(Deserialize)]
struct Manifest {
    manifest_sha256: String,
    candidate: Candidate,
}

#[derive(Deserialize)]
struct Candidate {
    destination: String,
    tip: String,
    members: Vec<Member>,
    sources: Vec<Source>,
    tree: Option<String>,
    base: Option<String>,
}

#[derive(Deserialize)]
struct Member {
    id: String,
    head_sha: String,
}

#[derive(Deserialize)]
struct Source {
    tasks: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct Task {
    member: String,
    task: String,
    project: String,
}

fn positive(raw: &str) -> bool {
    raw.parse::<i64>()
        .is_ok_and(|v| v > 0 && raw == v.to_string())
}

fn task_id(raw: &str) -> bool {
    slug(raw).is_ok()
}

impl Batch {
    pub fn links(&self, proof: &Proof, repo_slug: &str) -> Result<Value> {
        let p = &self.projection;
        let m = &p.manifest;
        let c = &m.candidate;
        let id = &proof.job.identity;
        let r = &id.revision;
        ensure!(
            self.state == "prepared"
                && p.version == 1
                && p.boundary == "private_fast"
                && lower_hex(&m.manifest_sha256, 64)
                && c.destination == MAIN
                && c.tip == r.sha
                && c.tree.as_ref().is_none_or(|tree| tree == &r.tree)
                && c.base.as_ref().is_none_or(|base| base == &r.prior_sha)
                && self
                    .pr_url
                    .strip_prefix(&format!("https://github.com/{repo_slug}/pull/"))
                    .is_some_and(positive),
            "wrong batch PR, candidate or verification boundary"
        );
        let expected_ref = match r.scope {
            Scope::Landed => MAIN.into(),
            Scope::Review => format!("refs/heads/ci-batch/{}", m.manifest_sha256),
        };
        ensure!(expected_ref == r.git_ref, "wrong batch ref");
        ensure!(
            !c.members.is_empty()
                && c.members.len() == c.sources.len()
                && c.members.len() == self.tasks.len(),
            "incomplete batch sources"
        );
        let mut members = BTreeSet::new();
        let mut tasks = BTreeSet::new();
        for ((member, source), row) in c.members.iter().zip(&c.sources).zip(&self.tasks) {
            ensure!(source.tasks.len() == 1, "expected one task per source");
            ensure!(
                !member.id.is_empty()
                    && lower_hex(&member.head_sha, 40)
                    && row.member == member.id
                    && row.task == source.tasks[0]
                    && row.task != row.project
                    && task_id(&row.task)
                    && task_id(&row.project)
                    && members.insert(&member.id)
                    && tasks.insert(&row.task),
                "incomplete batch task mapping"
            );
        }
        Ok(json!({
            "pr_url": self.pr_url,
            "manifest_sha256": m.manifest_sha256,
            "tasks": self.tasks,
            "candidate": r.sha,
            "sources": c.members.iter().map(|m| &m.head_sha).collect::<Vec<_>>(),
            "boundary": p.boundary,
            "run_id": id.run_id,
            "attempt": id.attempt
        }))
    }
}

fn check(
    args: &Observe,
    client: &Client,
    repo: &Repo,
    query: &Selector,
    result: &mut Value,
) -> Result<()> {
    ensure!(
        args.target.sha.as_ref().is_some_and(|s| lower_hex(s, 40))
            && args.run_id > 0
            && args.attempt > 0,
        "expected exact SHA, run and attempt"
    );
    if let Some(event) = &args.event {
        ensure!(
            (event == "push") == (query.scope == Scope::Landed),
            "event and scope disagree"
        );
    }
    let proof = client.lookup(query)?.context("no matching run")?;
    let job = &proof.job;
    let id = &job.identity;
    ensure!(
        id.run_id == args.run_id && id.attempt == args.attempt,
        "stale run or attempt"
    );
    ensure!(
        args.allow_skip.is_empty(),
        "skipped jobs cannot prove local CI"
    );
    let mut name = "local-ci";
    let policy = client.call(crate::ipc::Message::Doctor {
        repo: query.repo.clone(),
        sha: Some(id.revision.sha.clone()),
    })?;
    ensure!(
        policy["policy_sha256"] == id.revision.policy_sha256,
        "policy changed during observation"
    );
    let binding: Option<crate::config::Workflow> =
        serde_json::from_value(policy["workflow"].clone())?;
    if let Some(w) = &binding {
        name = &w.job;
        if let Some(workflow_id) = args.workflow_id {
            ensure!(
                workflow_id == w.id && args.workflow_path.as_ref() == Some(&w.path),
                "wrong pinned workflow"
            );
        }
    } else {
        ensure!(
            args.workflow_id.is_none(),
            "no workflow identity pinned by root"
        );
    }
    ensure!(
        args.require_job.is_empty() || args.require_job == [name],
        "incomplete or unexpected required jobs"
    );
    if let Some(path) = &args.batch {
        let repo_slug = repo
            .github
            .as_deref()
            .context("batch observation requires repo.github")?;
        result["batch"] = read_json::<Batch>(path)?.links(&proof, repo_slug)?;
    }
    result["run"] = json!(job);
    ensure!(job.state == State::Passed, "run did not pass");
    let current = client.lookup(query)?.context("run disappeared")?;
    ensure!(
        current.job.job_id == job.job_id && current.job.state == State::Passed,
        "attempt changed during observation"
    );
    result["jobs"] =
        json!([{"id":job.job_id,"name":name,"status":"completed","conclusion":"success"}]);
    Ok(())
}

pub fn run(args: &Observe, client: &Client, repo: &Repo, query: &Selector) -> (Value, bool) {
    let mut result = json!({
        "expected": query,
        "release_authority": false,
        "state": "held",
        "delivery": if query.scope == Scope::Landed { "awaiting_verification" } else { "review_only" }
    });
    match check(args, client, repo, query, &mut result) {
        Ok(()) => {
            result["state"] = json!("passed");
            (result, true)
        }
        Err(e) => {
            result["reason"] = json!(format!("{e:#}"));
            (result, false)
        }
    }
}
