use super::*;
use crate::config::{now_ms, run_declarative_hook};
use crate::land::{advance_release, mark_landed, trip_breaker, ReleaseAdvance};
use crate::merge_tree::merge_three_way;
use crate::store::{
    make_id, Plane1State, Plane2State, ReceiptIndexInput, StageSpanInput, SubmissionRow,
    MACHINE_PLANE1, MACHINE_PLANE2,
};
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

pub const RELEASE_BREAKER_THRESHOLD: usize = 2;

static ID_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_unique_id(prefix: &str, scope: &str, seed: &str) -> String {
    let seq = ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let ts = now_ms();
    make_id(prefix, format!("{scope}:{seed}:{ts}:{seq}").as_bytes())
}

struct TempPinGuard {
    repo_path: PathBuf,
    ref_name: String,
}

impl TempPinGuard {
    fn create(repo_path: &Path, ref_name: String, sha: &str) -> Result<Self> {
        vcs::git(repo_path, &["update-ref", &ref_name, sha])?;
        Ok(Self {
            repo_path: repo_path.to_path_buf(),
            ref_name,
        })
    }
}

impl Drop for TempPinGuard {
    fn drop(&mut self) {
        let _ = vcs::git(&self.repo_path, &["update-ref", "-d", &self.ref_name]);
    }
}

fn commit_tree(
    repo_path: &Path,
    tree_oid: &str,
    parents: &[&str],
    message: &str,
) -> Result<String> {
    let mut cmd = vcs::git_command(repo_path);
    cmd.env("GIT_AUTHOR_NAME", "local-ci")
        .env("GIT_AUTHOR_EMAIL", "local-ci@localhost")
        .env("GIT_COMMITTER_NAME", "local-ci")
        .env("GIT_COMMITTER_EMAIL", "local-ci@localhost")
        .arg("commit-tree")
        .arg(tree_oid);
    for parent in parents {
        cmd.arg("-p").arg(parent);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawning git commit-tree")?;
    child.stdin.take().unwrap().write_all(message.as_bytes())?;
    let out = child.wait_with_output()?;
    ensure!(
        out.status.success(),
        "git commit-tree failed: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    let sha = String::from_utf8(out.stdout)?.trim().to_owned();
    ensure!(lower_hex(&sha, 40), "invalid commit-tree SHA {sha}");
    Ok(sha)
}

fn build_wave_commit_message(wave_id: &str, batch: &[SubmissionRow]) -> String {
    let mut msg = format!(
        "local-ci: land wave {wave_id} ({} submission(s))\n",
        batch.len()
    );
    msg.push('\n');
    for sub in batch {
        if let Some(task) = &sub.task_id {
            msg.push_str(&format!("Task: {task}\n"));
        }
    }
    msg.push_str("Actor-Kind: service\n");
    msg.push_str("Agent-Role: integrator\n");
    msg.push_str(&format!("Wave: {wave_id}\n"));
    msg
}

fn diff_paths_between(repo_path: &Path, from_sha: &str, to_sha: &str) -> Vec<String> {
    if from_sha == to_sha {
        return Vec::new();
    }
    let Ok(bytes) = vcs::git_bytes(
        repo_path,
        &[
            "diff",
            "--no-renames",
            "--name-only",
            "-z",
            from_sha,
            to_sha,
        ],
    ) else {
        return Vec::new();
    };
    bytes
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .filter_map(|entry| std::str::from_utf8(entry).ok().map(str::to_owned))
        .collect()
}

fn format_conflict_reason(paths: &[String], reason: Option<&str>, route: &str) -> String {
    format!(
        "conflict: {}",
        json!({
            "paths": paths,
            "reason": reason,
            "route": route,
        })
    )
}

struct FoldBatchResult {
    clean: Vec<SubmissionRow>,
    merged_tree: Option<String>,
    conflicts: Vec<(SubmissionRow, String)>,
}

#[derive(Default)]
struct Plane1Summary {
    waves_landed: Vec<Value>,
    conflicts: Vec<Value>,
    failed: Vec<Value>,
    splits: usize,
}

impl Engine {
    /// Plane 1 conveyor processor: groups queued submissions per repo into waves,
    /// assembles candidate commits via Tier 0a/0b `merge_tree`, verifies candidate trees
    /// (with deterministic binary split on multi-submission failure), advances `refs/heads/main`
    /// via atomic CAS, signs and indexes `v1_ci_receipt`, calls `land::mark_landed`, and emits
    /// `wave.landed` onto `events_outbox`.
    pub fn process_pending_submissions(&self) -> Result<Value> {
        let _conveyor = self.conveyor_lock.lock().unwrap();
        let mut summary = Plane1Summary::default();

        for (repo_name, repo_cfg) in &self.registry.repos {
            let ro = self.store.open_readonly()?;
            if ro
                .repo_controls(Some(repo_name))?
                .first()
                .is_some_and(|c| c.paused)
            {
                continue;
            }
            let queued = ro.list_queued_submissions(repo_name)?;
            if queued.is_empty() {
                continue;
            }
            drop(ro);

            let base_main = vcs::read_git_ref_main(&repo_cfg.path)
                .or_else(|_| vcs::rev(&repo_cfg.path, MAIN))?;
            let sub_ids: Vec<String> = queued.iter().map(|s| s.submission_id.clone()).collect();
            let wave_id = next_unique_id("wave", repo_name, &base_main);
            self.store
                .create_wave(&wave_id, repo_name, &base_main, "partitioned", &sub_ids)?;

            for sub in &queued {
                let (_, seq) = self.store.transition_submission(
                    &sub.submission_id,
                    Plane1State::Integrating,
                    &format!("assigned to wave {wave_id}"),
                    None,
                    None,
                )?;
                self.events.publish(seq);
            }
            self.store.update_wave(&wave_id, "merging", None)?;

            let merge_started_ms = now_ms();
            let merge_timer = Instant::now();
            let FoldBatchResult {
                clean,
                merged_tree,
                conflicts: merge_conflicts,
            } = self.fold_batch_onto_base(repo_cfg, &base_main, &queued)?;
            let merge_ended_ms = now_ms();
            let merge_wall_ms = merge_timer.elapsed().as_millis() as u64;

            for (sub, reason) in merge_conflicts {
                let (_, seq) = self.store.transition_submission(
                    &sub.submission_id,
                    Plane1State::Quarantined,
                    &reason,
                    None,
                    None,
                )?;
                self.events.publish(seq);
                let _ = self.store.insert_stage_span(&StageSpanInput {
                    span_id: next_unique_id("span", &wave_id, &sub.submission_id),
                    job_id: None,
                    repo: repo_name.clone(),
                    diff_id: Some(sub.submission_id.clone()),
                    wave_id: Some(wave_id.clone()),
                    release_id: None,
                    plane: MACHINE_PLANE1.to_owned(),
                    stage: Plane1State::Integrating.as_str().to_owned(),
                    unit: format!("wave:{wave_id}"),
                    started_ms: merge_started_ms,
                    ended_ms: Some(merge_ended_ms),
                    wall_ms: merge_wall_ms,
                    cpu_user_ms: None,
                    cpu_sys_ms: None,
                    peak_rss_bytes: None,
                    io_bytes: None,
                    cache_hits: None,
                    cache_misses: None,
                    work_units_json: "[]".to_owned(),
                    replay_token: Some(sub.head_sha.clone()),
                });
                summary.conflicts.push(json!({
                    "repo": repo_name,
                    "wave_id": wave_id,
                    "submission_id": sub.submission_id,
                    "reason": reason,
                }));
            }

            let Some(tree_oid) = merged_tree else {
                self.store.update_wave(&wave_id, "conflict", None)?;
                continue;
            };

            let _ = self.store.insert_stage_span(&StageSpanInput {
                span_id: next_unique_id("span", &wave_id, "integrate"),
                job_id: None,
                repo: repo_name.clone(),
                diff_id: clean.first().map(|s| s.submission_id.clone()),
                wave_id: Some(wave_id.clone()),
                release_id: None,
                plane: MACHINE_PLANE1.to_owned(),
                stage: Plane1State::Integrating.as_str().to_owned(),
                unit: format!("wave:{wave_id}"),
                started_ms: merge_started_ms,
                ended_ms: Some(merge_ended_ms),
                wall_ms: merge_wall_ms,
                cpu_user_ms: None,
                cpu_sys_ms: None,
                peak_rss_bytes: None,
                io_bytes: None,
                cache_hits: None,
                cache_misses: None,
                work_units_json: "[]".to_owned(),
                replay_token: Some(tree_oid.clone()),
            });

            for sub in &clean {
                let (_, seq) = self.store.transition_submission(
                    &sub.submission_id,
                    Plane1State::Verifying,
                    &format!("verifying wave {wave_id}"),
                    None,
                    None,
                )?;
                self.events.publish(seq);
            }
            self.store.update_wave(&wave_id, "verifying", None)?;

            self.verify_and_land_batch(
                repo_name,
                repo_cfg,
                &wave_id,
                &base_main,
                &clean,
                Some(&tree_oid),
                &mut summary,
            )?;
        }

        Ok(json!({
            "ok": true,
            "waves_landed": summary.waves_landed,
            "conflicts": summary.conflicts,
            "failed": summary.failed,
            "splits": summary.splits,
        }))
    }

    fn fold_batch_onto_base(
        &self,
        repo_cfg: &Repo,
        base_main: &str,
        batch: &[SubmissionRow],
    ) -> Result<FoldBatchResult> {
        let mut acc_commit = base_main.to_owned();
        let mut acc_tree: Option<String> = None;
        let mut clean = Vec::new();
        let mut conflicts = Vec::new();

        for sub in batch {
            if sub.head_sha == acc_commit {
                let tree = vcs::git(
                    &repo_cfg.path,
                    &["rev-parse", &format!("{acc_commit}^{{tree}}")],
                )?;
                acc_tree = Some(tree);
                clean.push(sub.clone());
                continue;
            }
            let merge_base = vcs::git(&repo_cfg.path, &["merge-base", &acc_commit, &sub.head_sha])
                .unwrap_or_else(|_| sub.base_sha.clone());
            let outcome = merge_three_way(
                &repo_cfg.path,
                &merge_base,
                &acc_commit,
                &sub.head_sha,
                repo_cfg.merge.as_ref(),
            )?;
            match outcome.tree {
                Some(tree_oid) => {
                    let msg = format!("local-ci: fold {}", sub.submission_id);
                    let next_commit = commit_tree(
                        &repo_cfg.path,
                        &tree_oid,
                        &[&acc_commit, &sub.head_sha],
                        &msg,
                    )?;
                    acc_commit = next_commit;
                    acc_tree = Some(tree_oid);
                    clean.push(sub.clone());
                }
                None => {
                    let reason = format_conflict_reason(
                        &outcome.paths,
                        outcome.reason.as_deref(),
                        &outcome.route,
                    );
                    conflicts.push((sub.clone(), reason));
                }
            }
        }

        Ok(FoldBatchResult {
            clean,
            merged_tree: acc_tree,
            conflicts,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn verify_and_land_batch(
        &self,
        repo_name: &str,
        repo_cfg: &Repo,
        wave_id: &str,
        expected_base: &str,
        batch: &[SubmissionRow],
        premerged_tree: Option<&str>,
        summary: &mut Plane1Summary,
    ) -> Result<()> {
        let current_main =
            vcs::read_git_ref_main(&repo_cfg.path).or_else(|_| vcs::rev(&repo_cfg.path, MAIN))?;

        let (active_batch, tree_oid) = match premerged_tree {
            Some(tree) if current_main == expected_base => (batch.to_vec(), tree.to_owned()),
            _ => {
                let FoldBatchResult {
                    clean,
                    merged_tree,
                    conflicts,
                } = self.fold_batch_onto_base(repo_cfg, &current_main, batch)?;
                for (sub, reason) in conflicts {
                    let (_, seq) = self.store.transition_submission(
                        &sub.submission_id,
                        Plane1State::Quarantined,
                        &reason,
                        None,
                        None,
                    )?;
                    self.events.publish(seq);
                    summary.conflicts.push(json!({
                        "repo": repo_name,
                        "wave_id": wave_id,
                        "submission_id": sub.submission_id,
                        "reason": reason,
                    }));
                }
                match merged_tree {
                    Some(t) => (clean, t),
                    None => {
                        self.store.update_wave(wave_id, "conflict", None)?;
                        return Ok(());
                    }
                }
            }
        };

        let mut parents: Vec<&str> = Vec::with_capacity(active_batch.len() + 1);
        parents.push(&current_main);
        for sub in &active_batch {
            if sub.head_sha != current_main && !parents.contains(&sub.head_sha.as_str()) {
                parents.push(&sub.head_sha);
            }
        }
        let commit_msg = build_wave_commit_message(wave_id, &active_batch);
        let candidate_sha = commit_tree(&repo_cfg.path, &tree_oid, &parents, &commit_msg)?;

        let verify_started_ms = now_ms();
        let verify_timer = Instant::now();
        let verify_res = self.verify_wave_candidate(
            repo_name,
            repo_cfg,
            wave_id,
            &current_main,
            &candidate_sha,
            &tree_oid,
        );
        let verify_ended_ms = now_ms();
        let verify_wall_ms = verify_timer.elapsed().as_millis() as u64;

        let _ = self.store.insert_stage_span(&StageSpanInput {
            span_id: next_unique_id("span", wave_id, "verify"),
            job_id: None,
            repo: repo_name.to_owned(),
            diff_id: active_batch.first().map(|s| s.submission_id.clone()),
            wave_id: Some(wave_id.to_owned()),
            release_id: None,
            plane: MACHINE_PLANE1.to_owned(),
            stage: Plane1State::Verifying.as_str().to_owned(),
            unit: format!("wave:{wave_id}"),
            started_ms: verify_started_ms,
            ended_ms: Some(verify_ended_ms),
            wall_ms: verify_wall_ms,
            cpu_user_ms: None,
            cpu_sys_ms: None,
            peak_rss_bytes: None,
            io_bytes: None,
            cache_hits: None,
            cache_misses: None,
            work_units_json: "[]".to_owned(),
            replay_token: Some(candidate_sha.clone()),
        });

        match verify_res {
            Ok((report, policy_sha256)) => {
                let pub_started_ms = now_ms();
                let pub_timer = Instant::now();
                for sub in &active_batch {
                    let (_, seq) = self.store.transition_submission(
                        &sub.submission_id,
                        Plane1State::Publishing,
                        &format!("publishing wave {wave_id}"),
                        None,
                        None,
                    )?;
                    self.events.publish(seq);
                }
                self.store.update_wave(wave_id, "publishing", None)?;

                // Atomic compare-and-swap on refs/heads/main.
                if let Err(cas_err) = vcs::git(
                    &repo_cfg.path,
                    &["update-ref", MAIN, &candidate_sha, &current_main],
                ) {
                    for sub in &active_batch {
                        let (_, seq) = self.store.transition_submission(
                            &sub.submission_id,
                            Plane1State::Quarantined,
                            &format!("publish CAS failed: {cas_err:#}"),
                            None,
                            None,
                        )?;
                        self.events.publish(seq);
                    }
                    self.store.update_wave(wave_id, "failed", None)?;
                    return Err(cas_err).context("compare-and-swap on refs/heads/main");
                }

                let primary_sub_id = active_batch
                    .first()
                    .map(|s| s.submission_id.clone())
                    .unwrap_or_else(|| format!("sha:{candidate_sha}"));
                let job_id = self.record_wave_receipt(
                    repo_name,
                    repo_cfg,
                    &current_main,
                    &candidate_sha,
                    &tree_oid,
                    &policy_sha256,
                    &primary_sub_id,
                    report,
                )?;

                let pub_ended_ms = now_ms();
                let pub_wall_ms = pub_timer.elapsed().as_millis() as u64;
                let _ = self.store.insert_stage_span(&StageSpanInput {
                    span_id: next_unique_id("span", wave_id, "publish"),
                    job_id: Some(job_id),
                    repo: repo_name.to_owned(),
                    diff_id: Some(primary_sub_id),
                    wave_id: Some(wave_id.to_owned()),
                    release_id: None,
                    plane: MACHINE_PLANE1.to_owned(),
                    stage: Plane1State::Publishing.as_str().to_owned(),
                    unit: format!("wave:{wave_id}"),
                    started_ms: pub_started_ms,
                    ended_ms: Some(pub_ended_ms),
                    wall_ms: pub_wall_ms,
                    cpu_user_ms: None,
                    cpu_sys_ms: None,
                    peak_rss_bytes: None,
                    io_bytes: None,
                    cache_hits: None,
                    cache_misses: None,
                    work_units_json: "[]".to_owned(),
                    replay_token: Some(candidate_sha.clone()),
                });

                let mut landed_ids = Vec::with_capacity(active_batch.len());
                for sub in &active_batch {
                    mark_landed(
                        &self.store,
                        Some(&self.events),
                        repo_name,
                        repo_cfg,
                        &sub.submission_id,
                        &candidate_sha,
                    )?;
                    landed_ids.push(sub.submission_id.clone());
                }

                self.store
                    .update_wave(wave_id, "landed", Some(&candidate_sha))?;
                let seq = self.store.emit_event(
                    repo_name,
                    "wave.landed",
                    &json!({
                        "wave_id": wave_id,
                        "repo": repo_name,
                        "base_sha": current_main,
                        "head_sha": candidate_sha,
                        "job_id": job_id,
                        "submission_ids": landed_ids,
                    }),
                    false,
                )?;
                self.events.publish(seq);

                summary.waves_landed.push(json!({
                    "repo": repo_name,
                    "wave_id": wave_id,
                    "head_sha": candidate_sha,
                    "job_id": job_id,
                    "submission_ids": landed_ids,
                }));
                Ok(())
            }
            Err(err) if active_batch.len() <= 1 => {
                let reason = format!("verification failed: {err:#}");
                for sub in &active_batch {
                    let (_, seq) = self.store.transition_submission(
                        &sub.submission_id,
                        Plane1State::Quarantined,
                        &reason,
                        None,
                        None,
                    )?;
                    self.events.publish(seq);
                    summary.failed.push(json!({
                        "repo": repo_name,
                        "wave_id": wave_id,
                        "submission_id": sub.submission_id,
                        "reason": reason,
                    }));
                }
                self.store.update_wave(wave_id, "failed", None)?;
                let seq = self.store.emit_event(
                    repo_name,
                    "wave.failed",
                    &json!({
                        "wave_id": wave_id,
                        "repo": repo_name,
                        "reason": reason,
                    }),
                    false,
                )?;
                self.events.publish(seq);
                Ok(())
            }
            Err(err) => {
                // Deterministic binary split: isolate left half vs right half!
                summary.splits += 1;
                self.store.update_wave(wave_id, "split", None)?;
                let seq = self.store.emit_event(
                    repo_name,
                    "wave.split",
                    &json!({
                        "wave_id": wave_id,
                        "repo": repo_name,
                        "count": active_batch.len(),
                        "reason": format!("{err:#}"),
                    }),
                    false,
                )?;
                self.events.publish(seq);

                let mid = active_batch.len() / 2;
                let (left, right) = active_batch.split_at(mid);

                let left_ids: Vec<String> = left.iter().map(|s| s.submission_id.clone()).collect();
                let left_wave_id = next_unique_id("wave", repo_name, &format!("{wave_id}:L"));
                self.store.create_wave(
                    &left_wave_id,
                    repo_name,
                    &current_main,
                    "verifying",
                    &left_ids,
                )?;
                self.verify_and_land_batch(
                    repo_name,
                    repo_cfg,
                    &left_wave_id,
                    &current_main,
                    left,
                    None,
                    summary,
                )?;

                let after_left_main = vcs::read_git_ref_main(&repo_cfg.path)
                    .or_else(|_| vcs::rev(&repo_cfg.path, MAIN))?;
                let right_ids: Vec<String> =
                    right.iter().map(|s| s.submission_id.clone()).collect();
                let right_wave_id = next_unique_id("wave", repo_name, &format!("{wave_id}:R"));
                self.store.create_wave(
                    &right_wave_id,
                    repo_name,
                    &after_left_main,
                    "verifying",
                    &right_ids,
                )?;
                self.verify_and_land_batch(
                    repo_name,
                    repo_cfg,
                    &right_wave_id,
                    &after_left_main,
                    right,
                    None,
                    summary,
                )?;
                Ok(())
            }
        }
    }

    fn verify_wave_candidate(
        &self,
        repo_name: &str,
        repo_cfg: &Repo,
        wave_id: &str,
        base_main: &str,
        candidate_sha: &str,
        tree_oid: &str,
    ) -> Result<(Option<verdict::Envelope>, String)> {
        let files = vcs::verification_files(&repo_cfg.path, candidate_sha, self.owner)?;
        let policy_sha256 = digest(&serde_json::to_vec(&(self.policy(repo_cfg)?, files))?);

        let pin_ref = format!("refs/local-ci/waves/{wave_id}");
        let _pin_guard = TempPinGuard::create(&repo_cfg.path, pin_ref.clone(), candidate_sha)?;

        let jobs_dir = self.data.join("jobs");
        fs::create_dir_all(&jobs_dir)?;
        let scratch = tempfile::tempdir_in(&jobs_dir)?;
        let src = scratch.path().join("src");
        let out = scratch.path().join("out");
        let tmp = scratch.path().join("tmp");
        fs::create_dir_all(&out)?;
        fs::create_dir_all(&tmp)?;

        vcs::checked(
            vcs::git_command(Path::new("/"))
                .args(["clone", "--no-local", "--no-checkout", "--"])
                .arg(&repo_cfg.path)
                .arg(&src),
        )?;
        vcs::git(
            &src,
            &[
                "fetch",
                "--no-tags",
                "--no-auto-maintenance",
                "origin",
                &pin_ref,
            ],
        )?;
        vcs::git(&src, &["checkout", "--detach", candidate_sha])?;
        ensure!(
            vcs::rev(&src, "HEAD")? == candidate_sha,
            "wave checkout SHA mismatch"
        );

        let identity = Identity {
            run_id: 1,
            attempt: 1,
            revision: Revision {
                repo: repo_name.to_owned(),
                scope: Scope::Landed,
                git_ref: MAIN.to_owned(),
                sha: candidate_sha.to_owned(),
                tree: tree_oid.to_owned(),
                prior_sha: base_main.to_owned(),
                policy_sha256: policy_sha256.clone(),
            },
        };
        let steps = runner::steps(repo_cfg, &identity);
        ensure!(!steps.is_empty(), "missing check steps for {repo_name}");
        let plan = verdict::Plan::for_job(repo_cfg, &identity)?;
        let req = runner::Request {
            job_id: 1,
            preparing: false,
            identity: identity.clone(),
            target: tmp.clone(),
            steps: steps.clone(),
            prior: runner::PriorSeal::default(),
            pnpm: repo_cfg.pnpm,
            incremental: repo_cfg.incremental,
            network_fetch: repo_cfg.network_fetch.clone(),
            verification: plan.clone(),
            env: repo_cfg.env.clone(),
            artifacts: repo_cfg.artifacts.clone(),
        };

        let mut report = None;
        for (idx, step) in steps.iter().enumerate() {
            let (program, args) = step.split_first().context("empty verification step")?;
            let mut cmd = Command::new(program);
            cmd.current_dir(&src)
                .args(args)
                .stdin(Stdio::null())
                .env("CI", "true")
                .env("HOME", &tmp)
                .env("TMPDIR", &tmp)
                .env("GIT_TERMINAL_PROMPT", "0")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("LOCAL_CI_BUILD_SHA", candidate_sha)
                .env("LOCAL_CI_DIFF_BASE", base_main)
                .envs(&repo_cfg.env);
            let is_verdict_step = plan.is_some() && idx + 1 == steps.len();
            if let Some(p) = plan.as_ref().filter(|_| is_verdict_step) {
                p.environment(&mut cmd, &req, &out);
            }
            let output = cmd
                .output()
                .with_context(|| format!("running verification step {program}"))?;
            if let Some(p) = plan.as_ref().filter(|_| is_verdict_step) {
                let env_report = verdict::read(
                    &out,
                    Path::new(verdict::NAME),
                    rustix::process::geteuid().as_raw(),
                )?;
                env_report.validate(req.job_id, &identity, p)?;
                env_report.reconcile(output.status.code())?;
                verdict::check_binary(&src, &env_report, p, rustix::process::geteuid().as_raw())?;
                env_report.verdict.into_result()?;
                report = Some(env_report);
            } else {
                ensure!(
                    output.status.success(),
                    "step {program} exited {}: {}",
                    output.status,
                    String::from_utf8_lossy(&output.stderr).trim()
                );
            }
        }

        Ok((report, policy_sha256))
    }

    #[allow(clippy::too_many_arguments)]
    fn record_wave_receipt(
        &self,
        repo_name: &str,
        repo_cfg: &Repo,
        base_main: &str,
        candidate_sha: &str,
        tree_oid: &str,
        policy_sha256: &str,
        diff_id: &str,
        report: Option<verdict::Envelope>,
    ) -> Result<u64> {
        let _guard = self.admission[repo_name].lock().unwrap();
        let mirror = vcs::mirror_path(&self.data, repo_name);
        let _ = vcs::mirror(&mirror, repo_cfg, self.owner);
        let provenance = self.read_commit_provenance(repo_name, candidate_sha);
        let ts_ms = now_ms();
        let verdict_blob_sha256 = report.as_ref().and_then(|g| g.blob_sha256().ok());
        let plane1_stage_summary_json = report
            .as_ref()
            .and_then(|g| g.plane1_stage_summary_json(ts_ms).ok())
            .unwrap_or_else(|| "{}".to_owned());
        let work_units_json = report
            .as_ref()
            .and_then(|g| g.work_units_json().ok())
            .unwrap_or_else(|| "[]".to_owned());

        self.mutate(|ledger| {
            let last_tip = ledger
                .landings
                .iter()
                .rev()
                .find(|entry| entry.repo == repo_name)
                .map(|entry| entry.after.clone());
            let prior_sha = match last_tip {
                Some(prev) if prev != candidate_sha => prev,
                _ => base_main.to_owned(),
            };
            let revision = Revision {
                repo: repo_name.to_owned(),
                scope: Scope::Landed,
                git_ref: MAIN.to_owned(),
                sha: candidate_sha.to_owned(),
                tree: tree_oid.to_owned(),
                prior_sha: prior_sha.clone(),
                policy_sha256: policy_sha256.to_owned(),
            };
            let mut job = ledger.enqueue(&self.data, revision.clone(), None, None)?;
            job.state = State::Passed;
            ledger.jobs[(job.job_id - 1) as usize].state = State::Passed;
            ledger.landings.push(Landing {
                repo: repo_name.to_owned(),
                before: prior_sha.clone(),
                after: candidate_sha.to_owned(),
                job_id: job.job_id,
            });
            let proof = Receipt::issue(
                &self.key,
                &job.identity,
                Verdict::Passed,
                None,
                false,
                crate::receipt::Evidence {
                    preparation: None,
                    job_id: job.job_id,
                    runner_binary_sha256: self.binary.clone(),
                    gate: report,
                },
            )?;
            let proof_bytes = serde_json::to_vec(&proof)?;
            publish_evidence(&self.path(&job), &proof_bytes)?;
            let receipt_sha256 = digest(&proof_bytes);
            if let Ok(seq) = self.store.index_receipt(&ReceiptIndexInput {
                receipt_sha256,
                diff_id: Some(diff_id.to_owned()),
                repo: repo_name.to_owned(),
                git_sha: candidate_sha.to_owned(),
                tree_sha: tree_oid.to_owned(),
                prior_sha,
                job_id: job.job_id,
                run_id: job.identity.run_id,
                attempt: job.identity.attempt,
                mode: "landed".to_owned(),
                verdict: "passed".to_owned(),
                runner_binary_sha256: self.binary.clone(),
                verification_policy_sha256: policy_sha256.to_owned(),
                author_provenance_json: provenance.author_provenance_json,
                integrator_provenance_json: provenance.integrator_provenance_json,
                provenance_status: Some(provenance.provenance_status),
                issued_ms: ts_ms,
                verified_ms: Some(ts_ms),
                verdict_blob_sha256,
                plane1_stage_summary_json,
                work_units_json,
            }) {
                self.events.publish(seq);
            }
            Ok(job.job_id)
        })
    }

    /// Plane 2 coalescing release processor: coalesces all pending landed submissions/waves
    /// for a repo up to the latest landed tip into one release attempt, checks `release_breakers`,
    /// advances through `coalescing -> building -> rehearsing -> diffing -> cutting_over -> live`
    /// (or `reverted`) via `land::advance_release`, records `ci.plane2_release` stage spans with
    /// non-null `release_id`, and trips `release_breaker` on consecutive failures.
    pub fn process_pending_releases(&self) -> Result<Value> {
        let _release = self.release_lock.lock().unwrap();
        let mut releases_live = Vec::new();
        let mut releases_reverted = Vec::new();
        let mut held_by_breaker = Vec::new();

        for (repo_name, repo_cfg) in &self.registry.repos {
            let ro = self.store.open_readonly()?;
            if ro
                .repo_controls(Some(repo_name))?
                .first()
                .is_some_and(|c| c.paused)
            {
                continue;
            }
            let pending = ro.list_pending_release_submissions(repo_name)?;
            if pending.is_empty() {
                continue;
            }
            let active_breakers = ro.list_breakers(Some(repo_name), true)?;
            if !active_breakers.is_empty() {
                let fixes_any = pending.iter().any(|sub| {
                    sub.fixes_breaker_id.as_ref().is_some_and(|fix_id| {
                        active_breakers.iter().any(|b| &b.breaker_id == fix_id)
                    })
                });
                if !fixes_any {
                    let breaker_ids: Vec<String> = active_breakers
                        .iter()
                        .map(|b| b.breaker_id.clone())
                        .collect();
                    held_by_breaker.push(json!({
                        "repo": repo_name,
                        "breaker_ids": breaker_ids,
                        "pending_count": pending.len(),
                    }));
                    continue;
                }
            }

            let deployed_from_sha = ro
                .latest_live_release(repo_name)?
                .map(|r| r.target_sha)
                .or_else(|| pending.first().map(|s| s.base_sha.clone()));
            drop(ro);

            let submission_ids: Vec<String> =
                pending.iter().map(|s| s.submission_id.clone()).collect();
            let newest = pending.last().unwrap();
            let target_sha = newest
                .terminal_sha
                .clone()
                .unwrap_or_else(|| newest.head_sha.clone());
            let latest_wave_id = newest.wave_id.clone();
            let primary_diff_id = Some(newest.submission_id.clone());
            let release_id = next_unique_id("rel", repo_name, &target_sha);

            let coalesce_started_ms = now_ms();
            let (_, seq) = self.store.create_release(
                &release_id,
                repo_name,
                &target_sha,
                deployed_from_sha.as_deref(),
                submission_ids.len() as u64,
                Some(&self.binary),
            )?;
            self.events.publish(seq);
            let coalesce_ended_ms = now_ms();

            let mut stage_summary = Vec::new();
            let record_p2_span = |stage: Plane2State,
                                  started_ms: u64,
                                  ended_ms: u64,
                                  wall_ms: u64,
                                  summary: &mut Vec<Value>| {
                let _ = self.store.insert_stage_span(&StageSpanInput {
                    span_id: next_unique_id("span", &release_id, stage.as_str()),
                    job_id: None,
                    repo: repo_name.clone(),
                    diff_id: primary_diff_id.clone(),
                    wave_id: latest_wave_id.clone(),
                    release_id: Some(release_id.clone()),
                    plane: MACHINE_PLANE2.to_owned(),
                    stage: stage.as_str().to_owned(),
                    unit: format!("release:{release_id}"),
                    started_ms,
                    ended_ms: Some(ended_ms),
                    wall_ms,
                    cpu_user_ms: None,
                    cpu_sys_ms: None,
                    peak_rss_bytes: None,
                    io_bytes: None,
                    cache_hits: None,
                    cache_misses: None,
                    work_units_json: "[]".to_owned(),
                    replay_token: Some(target_sha.clone()),
                });
                summary.push(json!({
                    "stage_id": stage.as_str(),
                    "started_ms": started_ms,
                    "ended_ms": ended_ms,
                    "wall_ms": wall_ms,
                }));
            };

            record_p2_span(
                Plane2State::Coalescing,
                coalesce_started_ms,
                coalesce_ended_ms,
                coalesce_ended_ms.saturating_sub(coalesce_started_ms),
                &mut stage_summary,
            );

            for stage in [
                Plane2State::Building,
                Plane2State::Rehearsing,
                Plane2State::Diffing,
                Plane2State::CuttingOver,
            ] {
                let st_started_ms = now_ms();
                let st_timer = Instant::now();
                advance_release(
                    &self.store,
                    Some(&self.events),
                    ReleaseAdvance {
                        repo_name,
                        repo_cfg,
                        release_id: &release_id,
                        next: stage,
                        auto_reverted: false,
                        submission_ids: &submission_ids,
                    },
                )?;
                let st_ended_ms = now_ms();
                record_p2_span(
                    stage,
                    st_started_ms,
                    st_ended_ms,
                    st_timer.elapsed().as_millis() as u64,
                    &mut stage_summary,
                );
            }

            let adapter_result =
                self.run_plane2_release_adapter(repo_name, repo_cfg, &release_id, &target_sha);

            let live_result = match adapter_result {
                Ok(()) => {
                    let live_started_ms = now_ms();
                    let live_timer = Instant::now();
                    match advance_release(
                        &self.store,
                        Some(&self.events),
                        ReleaseAdvance {
                            repo_name,
                            repo_cfg,
                            release_id: &release_id,
                            next: Plane2State::Live,
                            auto_reverted: false,
                            submission_ids: &submission_ids,
                        },
                    ) {
                        Ok(out) => {
                            let live_ended_ms = now_ms();
                            record_p2_span(
                                Plane2State::Live,
                                live_started_ms,
                                live_ended_ms,
                                live_timer.elapsed().as_millis() as u64,
                                &mut stage_summary,
                            );
                            let _ = self.store.update_release_summary(
                                &release_id,
                                &serde_json::to_string(&stage_summary)?,
                            );
                            Ok(out)
                        }
                        Err(err) => Err(err),
                    }
                }
                Err(err) => Err(err),
            };

            match live_result {
                Ok(out) => {
                    releases_live.push(json!({
                        "repo": repo_name,
                        "release_id": release_id,
                        "target_sha": target_sha,
                        "coalesced_diff_count": submission_ids.len(),
                        "cleared_breakers": out["cleared_breakers"],
                    }));
                }
                Err(err) => {
                    let rev_started_ms = now_ms();
                    let rev_timer = Instant::now();
                    advance_release(
                        &self.store,
                        Some(&self.events),
                        ReleaseAdvance {
                            repo_name,
                            repo_cfg,
                            release_id: &release_id,
                            next: Plane2State::Reverted,
                            auto_reverted: true,
                            submission_ids: &submission_ids,
                        },
                    )?;
                    let rev_ended_ms = now_ms();
                    record_p2_span(
                        Plane2State::Reverted,
                        rev_started_ms,
                        rev_ended_ms,
                        rev_timer.elapsed().as_millis() as u64,
                        &mut stage_summary,
                    );
                    let _ = self.store.update_release_summary(
                        &release_id,
                        &serde_json::to_string(&stage_summary)?,
                    );

                    let failures = self
                        .store
                        .open_readonly()?
                        .consecutive_release_failures(repo_name)?;
                    let mut tripped_breaker_id = None;
                    if failures >= RELEASE_BREAKER_THRESHOLD {
                        let mut footprint = deployed_from_sha
                            .as_deref()
                            .map(|from| diff_paths_between(&repo_cfg.path, from, &target_sha))
                            .unwrap_or_default();
                        if footprint.is_empty() {
                            footprint.push("*".to_owned());
                        }
                        let reason = format!("consecutive release failures ({failures}): {err:#}");
                        let tripped = trip_breaker(
                            &self.store,
                            Some(&self.events),
                            repo_name,
                            &target_sha,
                            &footprint,
                            &reason,
                        )?;
                        tripped_breaker_id =
                            tripped["breaker"]["breaker_id"].as_str().map(str::to_owned);
                    }

                    releases_reverted.push(json!({
                        "repo": repo_name,
                        "release_id": release_id,
                        "target_sha": target_sha,
                        "consecutive_failures": failures,
                        "tripped_breaker_id": tripped_breaker_id,
                        "error": format!("{err:#}"),
                    }));
                }
            }
        }

        Ok(json!({
            "ok": true,
            "releases_live": releases_live,
            "releases_reverted": releases_reverted,
            "held_by_breaker": held_by_breaker,
        }))
    }

    fn run_plane2_release_adapter(
        &self,
        repo_name: &str,
        repo_cfg: &Repo,
        release_id: &str,
        target_sha: &str,
    ) -> Result<()> {
        let Some(publish) = &repo_cfg.publish else {
            return Ok(());
        };
        if publish.production_cmd.is_empty() {
            return Ok(());
        }
        let sealed_dir = repo_cfg.path.to_string_lossy();
        let argv: Vec<String> = publish
            .production_cmd
            .iter()
            .map(|arg| {
                arg.replace("{sealed_dir}", &sealed_dir)
                    .replace("{sha}", target_sha)
                    .replace("{release_id}", release_id)
            })
            .collect();
        run_declarative_hook(
            "publish.production_cmd",
            &argv,
            &repo_cfg.path,
            &[
                ("LOCAL_CI_REPO", repo_name.to_owned()),
                ("LOCAL_CI_RELEASE_ID", release_id.to_owned()),
                ("LOCAL_CI_TARGET_SHA", target_sha.to_owned()),
                ("LOCAL_CI_SHA", target_sha.to_owned()),
            ],
        )
    }

    /// Event-driven Plane 1 daemon loop: processes queued submissions on startup, then blocks
    /// on `EventBus` with zero busy-looping until new events arrive or the engine shuts down.
    pub fn run_conveyor_loop(self: Arc<Self>) {
        let mut cursor = 0u64;
        while !self.events.is_closed() {
            let before = self.events.current_seq();
            if let Err(e) = self.process_pending_submissions() {
                eprintln!("CI Plane 1 conveyor warning. {e:#}");
            }
            cursor = cursor.max(before);
            let observed = self.events.wait_for_seq(cursor, None);
            if self.events.is_closed() {
                break;
            }
            cursor = observed;
        }
    }

    /// Event-driven Plane 2 daemon loop: coalesces pending landed waves on startup, then blocks
    /// on `EventBus` with zero busy-looping until `wave.landed` / `queue.resumed` arrives.
    pub fn run_release_loop(self: Arc<Self>) {
        let mut cursor = 0u64;
        while !self.events.is_closed() {
            let before = self.events.current_seq();
            if let Err(e) = self.process_pending_releases() {
                eprintln!("CI Plane 2 release warning. {e:#}");
            }
            cursor = cursor.max(before);
            let observed = self.events.wait_for_seq(cursor, None);
            if self.events.is_closed() {
                break;
            }
            cursor = observed;
        }
    }
}
