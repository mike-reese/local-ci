use super::*;

const PIN: &str = "refs/land-queue/candidates/topic";

struct Candidate {
    base: String,
    sha: String,
}

impl Candidate {
    fn new(f: &Fixture) -> Result<Self> {
        let job = f.claim("main")?;
        execute_job(f, &job)?;
        let base = vcs::rev(&f.source, MAIN)?;
        let sha = vcs::rev(&f.source, "topic")?;
        vcs::git(&f.source, &["update-ref", PIN, &sha])?;
        Ok(Self { base, sha })
    }

    fn prepare(&self, f: &Fixture, key: &str) -> Result<(Value, bool)> {
        f.cli(&[
            "prepare",
            "--repo",
            &f.name,
            "--candidate",
            &self.sha,
            "--base",
            &self.base,
            "--ref",
            PIN,
            "--request-key",
            key,
            "--no-wait",
        ])
    }

    fn move_main(&self, f: &Fixture) -> Result<()> {
        vcs::git(&f.source, &["update-ref", MAIN, &self.sha, &self.base])?;
        Ok(())
    }
}

fn execute_job(f: &Fixture, job: &Job) -> Result<()> {
    f.engine.run_job(job, |id| {
        let dir = f.data.join("jobs").join(id.to_string());
        run_gate(&dir)
    })
}

fn inspect(f: &Fixture, command: &str, id: u64, key: &str) -> Result<(Value, bool)> {
    f.cli(&[
        command,
        "--repo",
        &f.name,
        "--job-id",
        &id.to_string(),
        "--request-key",
        key,
    ])
}

#[test]
fn prepare_replays_lost_ack_and_promotes_one_exact_job_after_restart() -> Result<()> {
    let f = Fixture::new("example")?;
    let c = Candidate::new(&f)?;
    let (queued, ok) = c.prepare(&f, "batch-a")?;
    assert!(ok);
    assert_eq!(queued["state"], "active");
    assert_eq!(queued["stage"], "queued");
    assert_eq!(queued["diff_base"], c.base);
    assert_eq!(queued["prior_sha"], c.base);
    let bytes = fs::read(f.data.join("ledger.json"))?;
    assert_eq!(c.prepare(&f, "batch-a")?.0, queued);
    assert_eq!(bytes, fs::read(f.data.join("ledger.json"))?);
    let job = f.engine.claim(&f.name)?.unwrap();
    assert_eq!(queued["job_id"], job.job_id);
    assert_eq!(queued["job_id"], queued["run_id"]);
    assert_eq!(queued["attempt"], 1);
    assert_eq!(
        inspect(&f, "prepare-status", job.job_id, "batch-a")?.0["stage"],
        "running"
    );
    execute_job(&f, &job)?;
    let (ready, ok) = inspect(&f, "prepare-status", job.job_id, "batch-a")?;
    assert!(ok);
    assert_eq!(ready["outcome"], "passed");
    assert_eq!(ready, c.prepare(&f, "batch-a")?.0);
    assert_eq!(f.status()?["sha"], c.base);
    let query = Selector {
        repo: f.name.clone(),
        scope: Scope::Landed,
        git_ref: MAIN.into(),
        sha: Some(c.sha.clone()),
        prior_sha: Some(c.base.clone()),
    };
    assert!(f.client.lookup(&query)?.is_none());
    let signed = f.engine.read_receipt(&job)?;
    assert!(signed
        .verify(key().public_key().as_ref(), &job.identity, false)
        .is_err());
    c.move_main(&f)?;
    let engine = f.reopen()?;
    let ack = f.publish(&engine, &query, false)?;
    assert_eq!(ack["job_id"], job.job_id);
    let proof = engine.lookup(&query)?.unwrap();
    assert_eq!(proof.job.identity, job.identity);
    assert_eq!(proof.job.state, State::Passed);
    let landed = proof.receipt.unwrap();
    landed.verify(key().public_key().as_ref(), &job.identity, false)?;
    assert_eq!(
        serde_json::to_value(signed.payload)?,
        serde_json::to_value(landed.payload)?
    );
    assert!(engine.claim(&f.name)?.is_none());
    let reopened = f.reopen()?;
    assert_eq!(f.publish(&reopened, &query, false)?, ack);
    assert!(reopened.claim(&f.name)?.is_none());
    let ledger = reopened.ledger.lock().unwrap();
    assert_eq!((ledger.jobs.len(), ledger.landings.len()), (2, 2));
    Ok(())
}

#[test]
fn prepare_key_is_bound_to_commit_ref_base_lane_and_attempt() -> Result<()> {
    let f = Fixture::new("example")?;
    let c = Candidate::new(&f)?;
    let next = vcs::rev(&f.source, "next")?;
    let query = Prepare {
        repo: f.name.clone(),
        candidate: c.sha.clone(),
        base: c.base.clone(),
        request_key: Some("batch-a".into()),
        candidate_ref: PIN.into(),
        speculative: false,
    };
    let reply = f.engine.prepare(query.clone())?;
    assert_eq!(f.reopen()?.prepare(query.clone())?, reply);
    for conflict in [
        Prepare {
            candidate: next.clone(),
            ..query.clone()
        },
        Prepare {
            candidate_ref: "refs/heads/topic".into(),
            ..query.clone()
        },
        Prepare {
            base: next.clone(),
            ..query.clone()
        },
        Prepare {
            speculative: true,
            ..query.clone()
        },
        Prepare {
            request_key: Some("batch-b".into()),
            ..query.clone()
        },
    ] {
        assert!(f.engine.prepare(conflict).is_err());
    }
    let id = reply["job_id"].as_u64().unwrap();
    assert!(inspect(&f, "prepare-status", id, "batch-b").is_err());
    assert!(inspect(&f, "prepare-cancel", id, "batch-b").is_err());
    assert!(inspect(&f, "prepare-status", 1, "batch-a").is_err());
    assert!(inspect(&f, "prepare-status", 0, "batch-a").is_err());
    let (cancelled, ok) = inspect(&f, "prepare-cancel", id, "batch-a")?;
    assert!(ok);
    assert_eq!(cancelled["stage"], "cancelled");
    assert_eq!(inspect(&f, "prepare-cancel", id, "batch-a")?.0, cancelled);
    let (retry, ok) = c.prepare(&f, "batch-a")?;
    assert!(!ok);
    assert_eq!(retry["job_id"], id);
    assert_eq!(retry["state"], "invalidated");
    assert_eq!(retry["outcome"], "cancelled");
    assert!(f.engine.claim(&f.name)?.is_none());
    assert!(f
        .engine
        .prepare(Prepare {
            candidate: next.clone(),
            request_key: Some("another".into()),
            ..query.clone()
        })
        .is_err());
    vcs::git(
        &f.source,
        &["update-ref", PIN, &vcs::rev(&f.source, "diverged")?],
    )?;
    assert!(f
        .engine
        .prepare(Prepare {
            candidate: vcs::rev(&f.source, "diverged")?,
            request_key: Some("another".into()),
            ..query
        })
        .is_err());
    Ok(())
}

#[test]
fn prepare_running_cancellation_cannot_ack_or_publish_before_cleanup() -> Result<()> {
    let f = Fixture::new("example")?;
    let c = Candidate::new(&f)?;
    c.prepare(&f, "cancel")?;
    let job = f.engine.claim(&f.name)?.unwrap();
    f.engine.run_job(&job, |id| {
        let (stopping, ack) = inspect(&f, "prepare-cancel", id, "cancel")?;
        assert!(!ack);
        assert_eq!(stopping["stage"], "stopping");
        assert_eq!(stopping["outcome"], "cancelled");
        assert!(runner::has_scratch(&f.data, id)?);
        run_gate(&f.data.join("jobs").join(id.to_string()))
    })?;
    assert!(!runner::has_scratch(&f.data, job.job_id)?);
    assert!(!f.engine.path(&job).exists());
    assert_eq!(
        inspect(&f, "prepare-cancel", job.job_id, "cancel")?.0["stage"],
        "cancelled"
    );
    c.move_main(&f)?;
    f.advance()?;
    let replacement = f.engine.claim(&f.name)?.unwrap();
    assert_ne!(job.job_id, replacement.job_id);
    Ok(())
}

#[test]
fn prepare_falls_back_on_stale_policy_prior_pin_or_malformed_proof() -> Result<()> {
    for fault in ["policy", "prior", "pin", "proof", "key", "tree", "artifact"] {
        let f = Fixture::new("example")?;
        let c = Candidate::new(&f)?;
        c.prepare(&f, "accepted")?;
        let job = f.engine.claim(&f.name)?.unwrap();
        execute_job(&f, &job)?;
        let path = f.engine.path(&job);
        match fault {
            "prior" => {
                f.engine.submit(f.query("main")?, true)?;
                let retry = f.engine.claim(&f.name)?.unwrap();
                execute_job(&f, &retry)?;
            }
            "pin" => {
                vcs::git(
                    &f.source,
                    &["update-ref", PIN, &vcs::rev(&f.source, "next")?],
                )?;
            }
            "policy" => {
                let mut config = f.engine.registry.clone();
                config
                    .repos
                    .get_mut(&f.name)
                    .unwrap()
                    .env
                    .insert("BUILD_KIND".into(), "updated".into());
                fs::write(&f.config, toml::to_string(&config)?)?;
            }
            "proof" => fs::write(&path, b"unverified")?,
            "artifact" => {
                let sealed = f
                    .data
                    .join("jobs")
                    .join(job.job_id.to_string())
                    .join("sealed");
                fs::create_dir(&sealed)?;
                fs::write(sealed.join("added"), "unverified")?;
            }
            "key" | "tree" => f.engine.mutate(|ledger| {
                let candidate = ledger.jobs.last_mut().unwrap();
                if fault == "tree" {
                    candidate.identity.revision.tree = "0".repeat(40);
                } else {
                    let mut swapped = serde_json::to_value(&*candidate)?;
                    swapped["preparation"]["request_key"] = json!("substitute");
                    *candidate = serde_json::from_value(swapped)?;
                }
                Ok(())
            })?,
            _ => unreachable!(),
        }
        c.move_main(&f)?;
        let engine = f.reopen()?;
        let query = f.query("main")?;
        let ack = f.publish(&engine, &query, false)?;
        assert_ne!(ack["job_id"], job.job_id, "promoted despite {fault}");
        assert_eq!(engine.lookup(&query)?.unwrap().job.state, State::Queued);
        let replacement = engine.claim(&f.name)?.unwrap();
        assert_eq!(replacement.job_id, ack["job_id"]);
        assert!(replacement.candidate().is_none());
    }
    Ok(())
}

#[test]
fn prepare_reports_verified_failure_and_never_reuses_a_failed_attempt() -> Result<()> {
    for (outcome, exit, status, detail) in [
        ("rejected", 1, "rejected", "rejected"),
        ("stalled", 66, "infrastructure", "stalled"),
        ("infra_error", 2, "infrastructure", "infrastructure"),
    ] {
        let f = Fixture::new("example")?;
        let (engine, base_job) = gate_fixture(&f, outcome, exit)?;
        let run = |job: &Job| {
            engine.run_job(job, |id| {
                run_gate(&f.data.join("jobs").join(id.to_string()))
            })
        };
        run(&base_job)?;
        let base = vcs::rev(&f.source, MAIN)?;
        let sha = vcs::rev(&f.source, "topic")?;
        vcs::git(&f.source, &["update-ref", PIN, &sha])?;
        let request = Prepare {
            repo: f.name.clone(),
            base: base.clone(),
            candidate: sha.clone(),
            candidate_ref: PIN.into(),
            request_key: Some("checked".into()),
            speculative: false,
        };
        let first = engine.prepare(request.clone())?;
        let job = engine.claim(&f.name)?.unwrap();
        run(&job)?;
        let failed = engine.prepare(request.clone())?;
        assert_eq!(failed["state"], status);
        assert_eq!(failed["outcome"], detail);
        assert_eq!(failed["ok"], false);
        assert_eq!(failed["job_id"], first["job_id"]);
        assert_eq!(engine.read_receipt(&job)?.payload.verdict, Verdict::Failed);
        if outcome == "rejected" {
            fs::write(engine.path(&job), "unverified")?;
            let changed = engine.prepare(request)?;
            assert_eq!(changed["outcome"], "invalidated");
            assert_eq!(changed["stage"], "superseded");
        }
        vcs::git(&f.source, &["update-ref", MAIN, &sha, &base])?;
        let ack = f.publish(&engine, &f.query("main")?, false)?;
        assert_ne!(ack["job_id"], job.job_id);
    }
    Ok(())
}

#[test]
fn prepare_prioritizes_required_jobs_and_holds_a_stale_runner_until_cleanup() -> Result<()> {
    let f = Fixture::new("example")?;
    let c = Candidate::new(&f)?;
    let sibling = "refs/land-queue/candidates/optional";
    let next = vcs::rev(&f.source, "next")?;
    vcs::git(&f.source, &["update-ref", sibling, &next])?;
    let optional = f.engine.prepare(Prepare {
        repo: f.name.clone(),
        candidate: next.clone(),
        base: c.base.clone(),
        candidate_ref: sibling.into(),
        request_key: Some("optional".into()),
        speculative: true,
    })?;
    let (required, _) = c.prepare(&f, "required")?;
    let job = f.engine.claim(&f.name)?.unwrap();
    assert_eq!(required["job_id"], job.job_id);
    f.engine.run_job(&job, |id| {
        vcs::git(&f.source, &["update-ref", PIN, &next])?;
        let (stale, ok) = inspect(&f, "prepare-status", id, "required")?;
        assert!(!ok);
        assert_eq!(stale["stage"], "stopping");
        assert_eq!(stale["outcome"], "invalidated");
        assert!(f.engine.claim(&f.name)?.is_none());
        run_gate(&f.data.join("jobs").join(id.to_string()))
    })?;
    let (stale, ok) = c.prepare(&f, "required")?;
    assert!(!ok);
    assert_eq!(stale["stage"], "superseded");
    assert!(!f.engine.path(&job).exists());
    assert!(!runner::has_scratch(&f.data, job.job_id)?);
    assert_eq!(f.engine.claim(&f.name)?.unwrap().job_id, optional["job_id"]);
    Ok(())
}

#[test]
fn prepare_concurrent_submissions_and_interrupted_publication_preserve_exact_receipt() -> Result<()>
{
    let f = Fixture::new("example")?;
    let c = Candidate::new(&f)?;
    let request = Prepare {
        repo: f.name.clone(),
        candidate: c.sha.clone(),
        base: c.base.clone(),
        candidate_ref: PIN.into(),
        request_key: Some("one".into()),
        speculative: false,
    };
    let responses = std::thread::scope(|s| {
        let readers: Vec<_> = (0..4)
            .map(|_| s.spawn(|| f.engine.prepare(request.clone())))
            .collect();
        readers
            .into_iter()
            .map(|reader| reader.join().unwrap())
            .collect::<Result<Vec<_>>>()
    })?;
    assert!(responses.iter().all(|r| r == &responses[0]));
    let job = f.engine.claim(&f.name)?.unwrap();
    execute_job(&f, &job)?;
    let ledger = f.data.join("ledger.json");
    let prepared = fs::read(&ledger)?;
    c.move_main(&f)?;
    let query = f.query("main")?;
    let ack = f.engine.admit_main(&query)?.unwrap();
    assert_eq!(ack.job_id, job.job_id);
    let proof = f.client.lookup(&query)?.unwrap();
    let path = f.engine.path(&proof.job);
    let receipt = fs::read(&path)?;
    let inode = path.metadata()?.ino();
    fs::write(&ledger, prepared)?;
    let recovered = f.reopen()?;
    assert!(recovered.lookup(&query)?.is_none());
    let replay = f.publish(&recovered, &query, false)?;
    assert_eq!(replay, serde_json::to_value(ack)?);
    assert_eq!(fs::read(&path)?, receipt);
    assert_eq!(path.metadata()?.ino(), inode);
    assert!(recovered.claim(&f.name)?.is_none());
    Ok(())
}

#[test]
fn prepare_worker_request_marks_only_unpromoted_candidates() -> Result<()> {
    let f = Fixture::new("example")?;
    let c = Candidate::new(&f)?;
    let request = |id: u64, expected: bool| -> Result<()> {
        let path = f
            .data
            .join("jobs")
            .join(id.to_string())
            .join("request.json");
        let mut raw: Value = read_json(&path)?;
        assert_eq!(
            raw["preparing"], expected,
            "job {id} missing preparation marker"
        );
        assert_eq!(path.metadata()?.mode() & 0o777, 0o444);
        let decoded: runner::Request = serde_json::from_value(raw.clone())?;
        assert_eq!(serde_json::to_value(decoded)?["preparing"], expected);
        raw.as_object_mut().unwrap().remove("preparing");
        let old: runner::Request = serde_json::from_value(raw.clone())?;
        assert_eq!(serde_json::to_value(old)?["preparing"], false);
        for wrong in [json!(null), json!("false"), json!(1)] {
            raw["preparing"] = wrong;
            assert!(serde_json::from_value::<runner::Request>(raw.clone()).is_err());
        }
        Ok(())
    };
    request(1, false)?;
    let review = f.claim("topic")?;
    execute_job(&f, &review)?;
    request(review.job_id, false)?;
    let sibling = "refs/land-queue/candidates/sibling";
    let next = vcs::rev(&f.source, "next")?;
    vcs::git(&f.source, &["update-ref", sibling, &next])?;
    let speculative = f.engine.prepare(Prepare {
        repo: f.name.clone(),
        candidate: next,
        base: c.base.clone(),
        candidate_ref: sibling.into(),
        request_key: Some("optional".into()),
        speculative: true,
    })?;
    let (required, _) = c.prepare(&f, "required")?;
    for reply in [required, speculative] {
        let job = f.engine.claim(&f.name)?.unwrap();
        assert_eq!(job.job_id, reply["job_id"]);
        execute_job(&f, &job)?;
        request(job.job_id, true)?;
    }
    c.move_main(&f)?;
    f.advance()?;
    let query = f.query("main")?;
    let promoted = f.engine.lookup(&query)?.unwrap().job;
    assert_eq!(promoted.state, State::Passed);
    request(promoted.job_id, true)?;
    f.engine.submit(query, true)?;
    let retry = f.engine.claim(&f.name)?.unwrap();
    assert_eq!(retry.identity.run_id, promoted.identity.run_id);
    assert_eq!(retry.identity.attempt, 2);
    execute_job(&f, &retry)?;
    request(retry.job_id, false)?;
    Ok(())
}
