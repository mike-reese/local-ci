---------------------------- MODULE LocalCi ----------------------------
(* Formal state machine of local-ci (V-01..V-16).
   Tagged-sum mode splits six orthogonal planes without Cartesian blowup:
     1. mode = "lifecycle": coordinator ledger, continuous landing journal,
        per-repo single-runner claim, restart reconciliation, immutable
        root-signed receipts, sealed artifacts, contiguous-chain smart gate,
        monotonic artifact carry-forward, and lease-safe target GC
        (engine.rs, receipt.rs, gc.rs). Bound: 1 representative repo
        (bisimilar to N independent repos), 2 sequential landed commits,
        1 concurrent review slot, 1 retry on failed landed tip.
     2. mode = "sandbox": isolated bwrap worker boundary, canonical /tmp/ci
        src/out/target mounts, canonicalized SCCACHE_SERVER_UDS, read-only
        immutable dependency binds without bulk copy, writable per-job pnpm
        index.db isolation, persistent target cargo-registry-src, and peer
        target hiding (runner.rs). Bound: 2 sequential jobs, 2 target keys.
     3. mode = "verification": a terminal result, signed evidence, a runner
        or policy update, then two admissions against one journal entry.
     4. mode = "preparation": one pinned job, acknowledgement loss, stop or
        completion, then journal publication and retry after a restart.
     5. mode = "preemption": a running preparation, competing admission,
        worker activation, verified stop and retry, exit and cleanup.
     6. mode = "recovery": restart with a missing, mismatched or verified
        preparation request and a successful, failed or unknown stop. *)
EXTENDS Naturals

CONSTANT Broken

(* Each repository has an independent admission lock, claim queue, and GC root
   in engine.rs; one representative repo is bisimilar to N repos in lifecycle mode,
   while cross-repo target isolation is verified in sandbox mode (V-08). *)
Repos == {"app"}
LandedRevs == 1..2
JobIds == 1..2
TargetKeys == {"t1", "t2"}
DeployKinds == {"nothing", "web", "restart"}
EmptyKey == <<"none", "none", "none", "none">>

DeployRank(k) ==
    IF k = "nothing" THEN 0
    ELSE IF k = "web" THEN 1
    ELSE 2

(* Neutral zero values for the inactive mode keep state space compact. *)
EmptyLifecycle ==
    [preparing |-> FALSE,
     worker |-> [phase |-> 0, cause |-> "none", request |-> "none", window |-> "none",
                 stopping |-> FALSE, launched |-> FALSE, live |-> FALSE, stops |-> 0,
                 lease |-> FALSE, scratch |-> FALSE, claims |-> 0, passed |-> FALSE],
     prep |-> [phase |-> 0, jobs |-> 0, starts |-> 0, state |-> "none",
               landed |-> FALSE, receipts |-> 0, ack |-> 0, fault |-> "none"],
     contract |-> [phase |-> 0, terminal |-> "none", change |-> "none",
                   current |-> FALSE, workerExit |-> 2, signedPass |-> FALSE, reused |-> FALSE,
                   queued |-> FALSE, attempt |-> 1, landings |-> 1],
     mainTip |-> [r \in Repos |-> 0],
     landed |-> [r \in Repos |-> [k \in LandedRevs |-> FALSE]],
     landedPrior |-> [r \in Repos |-> [k \in LandedRevs |-> 0]],
     jobState |-> [r \in Repos |-> [k \in LandedRevs |-> "none"]],
     attempt |-> [r \in Repos |-> [k \in LandedRevs |-> 0]],
     gateMode |-> [r \in Repos |-> [k \in LandedRevs |-> "none"]],
     gatePolicyMatched |-> [r \in Repos |-> [k \in LandedRevs |-> FALSE]],
     deployRequired |-> [r \in Repos |-> [k \in LandedRevs |-> "restart"]],
     builtKind |-> [r \in Repos |-> [k \in LandedRevs |-> "none"]],
     reviewRunning |-> [r \in Repos |-> FALSE],
     online |-> TRUE,
     crashedUnreconciled |-> FALSE,
     leasedTarget |-> [r \in Repos |-> FALSE],
     targetPresent |-> [r \in Repos |-> TRUE],
     receipt |-> [r \in Repos |-> [k \in LandedRevs |-> "none"]],
     receiptSigner |-> [r \in Repos |-> [k \in LandedRevs |-> "none"]],
     receiptOverwritten |-> FALSE,
     promoted |-> [r \in Repos |-> "none"],
     promotedRev |-> [r \in Repos |-> 0]]

EmptySandbox ==
    [nextJob |-> 1,
     activeJob |-> 0,
     hostTarget |-> "t1",
     depHasSymlink |-> FALSE,
     depHasCreds |-> TRUE,
     mounted |-> FALSE,
     mountSrc |-> "none",
     mountCargoHome |-> "none",
     mountTarget |-> "none",
     envSccacheUds |-> "none",
     depMode |-> "none",
     exposedCreds |-> FALSE,
     acceptedSymlink |-> FALSE,
     seedMutated |-> FALSE,
     pnpmDbSeedMutated |-> FALSE,
     registrySrcUnpacked |-> FALSE,
     registrySrcPersisted |-> FALSE,
     peerTargetVisible |-> FALSE,
     firstCacheKey |-> EmptyKey,
     secondCacheKey |-> EmptyKey,
     firstTargetDir |-> "none",
     secondTargetDir |-> "none",
     secondUnpackSkipped |-> FALSE]

VARIABLES mode, lc, sb
vars == <<mode, lc, sb>>

(* =====================================================================
   MODE 1: COORDINATOR LIFECYCLE (engine.rs, receipt.rs, gc.rs)
   ===================================================================== *)

LcActiveCount(s, r) ==
    (IF s.jobState[r][1] = "running" THEN 1 ELSE 0)
    + (IF s.jobState[r][2] = "running" THEN 1 ELSE 0)
    + (IF s.reviewRunning[r] THEN 1 ELSE 0)

LcHasRunning(s, r) == LcActiveCount(s, r) > 0

(* engine.rs::record_landing / admit_main *)
LcRecordLanding(r, nextRev, priorRev) ==
    /\ mode = "lifecycle"
    /\ lc.online
    /\ nextRev \in LandedRevs
    /\ ~lc.landed[r][nextRev]
    /\ IF Broken = "V-02a"
       THEN priorRev \in 0..2 /\ priorRev # nextRev
       ELSE priorRev = lc.mainTip[r] /\ nextRev = lc.mainTip[r] + 1
    /\ lc' = [lc EXCEPT
        !.mainTip[r] = nextRev,
        !.landed[r][nextRev] = TRUE,
        !.landedPrior[r][nextRev] = priorRev,
        !.jobState[r][nextRev] = "queued",
        !.attempt[r][nextRev] = 1]
    /\ UNCHANGED <<mode, sb>>

LcPriorSealValid(s, r, k, policyMatch) ==
    LET p == s.landedPrior[r][k] IN
    /\ p \in LandedRevs
    /\ s.jobState[r][p] = "passed"
    /\ s.receipt[r][p] = "exact_sealed"
    /\ s.receiptSigner[r][p] = "root"
    /\ policyMatch

(* engine.rs::claim + prior_seal for landed job + gc::acquire *)
LcClaimLanded(r, k, policyMatch, reqKind) ==
    /\ mode = "lifecycle"
    /\ lc.online
    /\ k \in LandedRevs
    /\ policyMatch \in BOOLEAN
    /\ reqKind \in DeployKinds
    /\ (k = 2 \/ (policyMatch = FALSE /\ reqKind = "restart"))
    /\ lc.jobState[r][k] = "queued"
    /\ (~LcHasRunning(lc, r) \/ Broken = "V-01a")
    /\ LET priorValid == LcPriorSealValid(lc, r, k, policyMatch)
           chosenGate ==
               IF Broken = "V-10a" THEN "smart"
               ELSE IF priorValid THEN "smart"
               ELSE "full"
           chosenBuild ==
               IF Broken = "V-11a" THEN "nothing"
               ELSE IF priorValid THEN reqKind
               ELSE "restart"
       IN lc' = [lc EXCEPT
            !.preparing = Broken = "V-14a",
            !.jobState[r][k] = "running",
            !.gateMode[r][k] = chosenGate,
            !.gatePolicyMatched[r][k] = policyMatch,
            !.deployRequired[r][k] = reqKind,
            !.builtKind[r][k] = chosenBuild,
            !.leasedTarget[r] = TRUE,
            !.targetPresent[r] = TRUE]
    /\ UNCHANGED <<mode, sb>>

(* engine.rs::claim for review job *)
LcClaimReview(r) ==
    /\ mode = "lifecycle"
    /\ lc.online
    /\ ~lc.reviewRunning[r]
    /\ (~LcHasRunning(lc, r) \/ Broken = "V-01a")
    /\ lc' = [lc EXCEPT
        !.preparing = Broken = "V-14b",
        !.reviewRunning[r] = TRUE,
        !.leasedTarget[r] = TRUE,
        !.targetPresent[r] = TRUE]
    /\ UNCHANGED <<mode, sb>>

LcFinishReview(r) ==
    /\ mode = "lifecycle"
    /\ lc.online
    /\ lc.reviewRunning[r]
    /\ lc' = [lc EXCEPT
        !.reviewRunning[r] = FALSE,
        !.leasedTarget[r] = (lc.jobState[r][1] = "running" \/ lc.jobState[r][2] = "running")]
    /\ UNCHANGED <<mode, sb>>

(* engine.rs::finish + config::publish_evidence + receipt::issue *)
LcFinishLanded(r, k, verdict, signer) ==
    /\ mode = "lifecycle"
    /\ lc.online
    /\ k \in LandedRevs
    /\ lc.jobState[r][k] = "running"
    /\ verdict \in {"passed", "failed"}
    /\ signer \in {"root", "builder"}
    /\ (signer = "root" \/ Broken = "V-04a")
    /\ (lc.receipt[r][k] = "none" \/ Broken = "V-04b")
    /\ LET stillRunning ==
           (IF k = 1 THEN lc.jobState[r][2] = "running" ELSE lc.jobState[r][1] = "running")
           \/ lc.reviewRunning[r]
       IN lc' = [lc EXCEPT
            !.jobState[r][k] = verdict,
            !.leasedTarget[r] = stillRunning,
            !.receipt[r][k] = IF verdict = "passed" THEN "exact_sealed" ELSE "failed",
            !.receiptSigner[r][k] = signer,
            !.receiptOverwritten = lc.receiptOverwritten \/ (lc.receipt[r][k] # "none")]
    /\ UNCHANGED <<mode, sb>>

(* engine.rs::submit(..., retry=true) on failed landed tip *)
LcRetryFailed(r, k) ==
    /\ mode = "lifecycle"
    /\ lc.online
    /\ k \in LandedRevs
    /\ k = lc.mainTip[r]
    /\ lc.jobState[r][k] = "failed"
    /\ lc.attempt[r][k] = 1
    /\ lc' = [lc EXCEPT
        !.jobState[r][k] = "queued",
        !.attempt[r][k] = 2,
        !.receipt[r][k] = "none",
        !.receiptSigner[r][k] = "none"]
    /\ UNCHANGED <<mode, sb>>

(* engine.rs::reconcile + gc::recover on coordinator crash/restart *)
LcCrashAndRestart ==
    /\ mode = "lifecycle"
    /\ lc.online
    /\ \E r \in Repos : LcHasRunning(lc, r)
    /\ lc' = IF Broken = "V-03a"
             THEN [lc EXCEPT !.crashedUnreconciled = TRUE]
             ELSE [lc EXCEPT
                    !.crashedUnreconciled = FALSE,
                    !.reviewRunning = [r \in Repos |-> FALSE],
                    !.leasedTarget = [r \in Repos |-> FALSE],
                    !.jobState = [r \in Repos |->
                        [k \in LandedRevs |->
                            IF lc.jobState[r][k] = "running"
                            THEN (IF lc.receipt[r][k] = "exact_sealed" THEN "passed" ELSE "failed")
                            ELSE lc.jobState[r][k]]]]
    /\ UNCHANGED <<mode, sb>>

(* gc.rs::prune *)
LcGcPrune(r) ==
    /\ mode = "lifecycle"
    /\ lc.online
    /\ lc.targetPresent[r]
    /\ (~lc.leasedTarget[r] \/ Broken = "V-05a")
    /\ lc' = [lc EXCEPT !.targetPresent[r] = FALSE]
    /\ UNCHANGED <<mode, sb>>

(* receipt.rs::verify + deploy/sealer promotion decision *)
LcPromote(r, basis) ==
    /\ mode = "lifecycle"
    /\ lc.online
    /\ lc.mainTip[r] \in LandedRevs
    /\ lc.promotedRev[r] < lc.mainTip[r]
    /\ LET tip == lc.mainTip[r] IN
       \/ /\ basis = "exact_sealed"
          /\ lc.jobState[r][tip] = "passed"
          /\ lc.receipt[r][tip] = "exact_sealed"
          /\ lc.receiptSigner[r][tip] = "root"
          /\ lc' = [lc EXCEPT !.promoted[r] = "exact_sealed", !.promotedRev[r] = tip]
       \/ /\ Broken = "V-04a"
          /\ basis = "review_or_stale"
          /\ lc' = [lc EXCEPT !.promoted[r] = "review_or_stale", !.promotedRev[r] = tip]
       \/ /\ Broken = "V-04b"
          /\ basis = "digest_mismatch"
          /\ lc.jobState[r][tip] = "passed"
          /\ lc' = [lc EXCEPT !.promoted[r] = "digest_mismatch", !.promotedRev[r] = tip]
    /\ UNCHANGED <<mode, sb>>

LcDone ==
    /\ mode = "lifecycle"
    /\ \A r \in Repos :
        lc.mainTip[r] = 2 /\ lc.promotedRev[r] = 2 /\ ~LcHasRunning(lc, r)
    /\ UNCHANGED vars

(* =====================================================================
   MODE 2: SANDBOX BOUNDARY, DEPS & CACHE INVARIANCE (runner.rs)
   ===================================================================== *)

(* Inject a bad symlink into cache/dependencies to test fail-closed validation. *)
SbToggleBadDepSymlink ==
    /\ mode = "sandbox"
    /\ ~sb.mounted
    /\ sb.nextJob = 1
    /\ ~sb.depHasSymlink
    /\ sb' = [sb EXCEPT !.depHasSymlink = TRUE]
    /\ UNCHANGED <<mode, lc>>

(* runner.rs::plan_dependencies + prepare_mountpoints + sandbox + step_env
   and gc.rs::target (policy_sha256 changes between job 1 and job 2 while Cargo.lock is unchanged). *)
SbMountAndStart(targetKey) ==
    /\ mode = "sandbox"
    /\ ~sb.mounted
    /\ sb.nextJob \in JobIds
    /\ targetKey \in TargetKeys
    /\ (~sb.depHasSymlink \/ Broken = "V-07c")
    /\ LET jid == sb.nextJob
           resolvedTarget == IF Broken = "V-09a" THEN targetKey ELSE "lock_only_target"
           srcPath == IF Broken = "V-06a" THEN (IF jid = 1 THEN "job1_src" ELSE "job2_src") ELSE "canonical_src"
           cargoHome == IF Broken = "V-06a" THEN (IF jid = 1 THEN "job1_cargo" ELSE "job2_cargo") ELSE "canonical_cargo"
           targetPath == IF Broken = "V-06c" THEN targetKey ELSE "canonical_target"
           sccacheUds == IF Broken = "V-06b" THEN (IF jid = 1 THEN "job1_uds" ELSE "job2_uds") ELSE "canonical_uds"
           depMountMode ==
               IF Broken = "V-07a" THEN "rw_bind"
               ELSE IF Broken = "V-07b" THEN "bulk_copy"
               ELSE "ro_bind"
           regSrcPersisted == Broken # "V-08a"
           peerVisible == Broken = "V-08b"
           credsExposed == Broken = "V-07c" /\ sb.depHasCreds
           symlinkAccepted == Broken = "V-07c" /\ sb.depHasSymlink
       IN sb' = [sb EXCEPT
            !.activeJob = jid,
            !.hostTarget = resolvedTarget,
            !.mounted = TRUE,
            !.mountSrc = srcPath,
            !.mountCargoHome = cargoHome,
            !.mountTarget = targetPath,
            !.envSccacheUds = sccacheUds,
            !.depMode = depMountMode,
            !.exposedCreds = credsExposed,
            !.acceptedSymlink = symlinkAccepted,
            !.registrySrcPersisted = regSrcPersisted,
            !.peerTargetVisible = peerVisible]
    /\ UNCHANGED <<mode, lc>>

(* Worker runs inside bwrap: attempts dependency write, builds Cargo crate,
   computes cache key from <<mountSrc, mountCargoHome, mountTarget, envSccacheUds>>,
   and exits. *)
SbExecuteAndExit ==
    /\ mode = "sandbox"
    /\ sb.mounted
    /\ LET cacheKey == <<sb.mountSrc, sb.mountCargoHome, sb.mountTarget, sb.envSccacheUds>>
           sharedMutated == sb.depMode = "rw_bind"
           dbSeedMutated == sb.depMode = "rw_bind"
           skippedUnpack == (sb.activeJob = 2) /\ sb.registrySrcUnpacked /\ sb.registrySrcPersisted
       IN sb' = [sb EXCEPT
            !.mounted = FALSE,
            !.nextJob = sb.activeJob + 1,
            !.seedMutated = sb.seedMutated \/ sharedMutated,
            !.pnpmDbSeedMutated = sb.pnpmDbSeedMutated \/ dbSeedMutated,
            !.registrySrcUnpacked = TRUE,
            !.firstCacheKey = IF sb.activeJob = 1 THEN cacheKey ELSE sb.firstCacheKey,
            !.secondCacheKey = IF sb.activeJob = 2 THEN cacheKey ELSE sb.secondCacheKey,
            !.firstTargetDir = IF sb.activeJob = 1 THEN sb.hostTarget ELSE sb.firstTargetDir,
            !.secondTargetDir = IF sb.activeJob = 2 THEN sb.hostTarget ELSE sb.secondTargetDir,
            !.secondUnpackSkipped = IF sb.activeJob = 2 THEN skippedUnpack ELSE sb.secondUnpackSkipped]
    /\ UNCHANGED <<mode, lc>>

SbDone ==
    /\ mode = "sandbox"
    /\ ~sb.mounted
    /\ (sb.nextJob > 2 \/ sb.depHasSymlink)
    /\ UNCHANGED vars

(* Structured verdict, independent runner provenance and tip policy rotation.
   One fault at a time suffices to witness each failed prerequisite. *)
Terminals == {"pass", "missing", "wrong_attempt", "exit_conflict", "dirty",
              "partial", "binary_mismatch", "rejected", "stalled", "infra_error"}
Changes == {"none", "runner", "config", "graph", "abi", "compiler"}
Evidence == lc.contract
PolicyChanged == Evidence.change \in {"config", "graph", "abi", "compiler"}

ObserveTerminal(terminal, change, current) ==
    /\ mode = "verification"
    /\ Evidence.phase = 0
    /\ lc' = [lc EXCEPT !.contract.phase = 1,
                         !.contract.terminal = terminal,
                         !.contract.change = change,
                         !.contract.current = current]
    /\ UNCHANGED <<mode, sb>>

SignTerminal ==
    /\ mode = "verification"
    /\ Evidence.phase = 1
    /\ LET valid == Evidence.terminal = "pass"
                    \/ (Broken = "V-10b" /\ Evidence.terminal = "exit_conflict")
                    \/ (Broken = "V-10c" /\ Evidence.terminal = "dirty")
                    \/ (Broken = "V-10d" /\ Evidence.terminal = "wrong_attempt")
           workerExit == CASE valid -> 0
                        [] Evidence.terminal = "rejected" /\ Broken # "V-10f" -> 1
                        [] Evidence.terminal = "stalled" /\ Broken # "V-10g" -> 66
                        [] Evidence.terminal = "exit_conflict" /\ Broken = "V-10h" -> 1
                        [] OTHER -> 2
       IN lc' = [lc EXCEPT !.contract.phase = 2,
                          !.contract.workerExit = workerExit,
                          !.contract.signedPass = valid]
    /\ UNCHANGED <<mode, sb>>

AdmitTip ==
    /\ mode = "verification"
    /\ Evidence.phase \in 2..3
    /\ LET eligible == Evidence.signedPass /\ (~PolicyChanged \/ Broken = "V-12a")
                       /\ ~(Broken = "V-10e" /\ Evidence.change = "runner")
           rotate == PolicyChanged /\ (Evidence.current \/ Broken = "V-12b")
                     /\ (~Evidence.queued \/ Broken = "V-12c")
                     /\ Broken # "V-12d"
       IN lc' = [lc EXCEPT !.contract.phase = Evidence.phase + 1,
                          !.contract.reused = eligible,
                          !.contract.queued = Evidence.queued \/ rotate,
                          !.contract.attempt = IF rotate THEN Evidence.attempt + 1 ELSE Evidence.attempt,
                          !.contract.landings = IF rotate /\ Broken = "V-12e" THEN 2 ELSE 1]
    /\ UNCHANGED <<mode, sb>>

VerificationDone == mode = "verification" /\ Evidence.phase = 4 /\ UNCHANGED vars

(* Claims run at most once. Request retries use the same persisted key. A
   preparation is private even when signed. Only landing exposes a receipt. *)
P == lc.prep
PrepFaults == {"none", "candidate", "base", "prior", "policy", "signature", "pin", "artifact"}
PrepSubmit ==
    /\ mode = "preparation"
    /\ P.phase = 0
    /\ lc' = [lc EXCEPT !.prep.phase = 1, !.prep.jobs = 1, !.prep.state = "queued"]
    /\ UNCHANGED <<mode, sb>>

PrepReplay ==
    /\ mode = "preparation"
    /\ P.phase = 1
    /\ lc' = [lc EXCEPT !.prep.phase = 2, !.prep.jobs = IF Broken = "V-13a" THEN 2 ELSE 1]
    /\ UNCHANGED <<mode, sb>>

PrepClaim(stop, speculative) ==
    /\ mode = "preparation"
    /\ P.phase = 2
    /\ lc' = [lc EXCEPT !.prep.phase = 3, !.prep.starts = IF stop THEN 0 ELSE 1,
                         !.preparing = ~stop /\ (IF speculative THEN Broken # "V-14c" ELSE Broken # "V-14d"),
                         !.prep.state = IF stop THEN "cancelled" ELSE "running"]
    /\ UNCHANGED <<mode, sb>>

PrepFinish(result) ==
    /\ mode = "preparation"
    /\ P.phase = 3
    /\ LET status == IF P.state = "cancelled" THEN P.state ELSE result
       IN lc' = [lc EXCEPT !.prep.phase = 4, !.prep.state = status,
                           !.prep.landed = Broken = "V-13b" /\ status = "passed"]
    /\ UNCHANGED <<mode, sb>>

PrepLand(fault) ==
    /\ mode = "preparation"
    /\ P.phase = 4
    /\ LET match == fault = "none"
                    \/ (Broken = "V-13c" /\ fault = "candidate")
                    \/ (Broken = "V-13d" /\ fault = "base")
                    \/ (Broken = "V-13e" /\ fault = "prior")
                    \/ (Broken = "V-13f" /\ fault = "policy")
                    \/ (Broken = "V-13g" /\ fault = "signature")
                    \/ (Broken = "V-13h" /\ fault = "pin")
                    \/ (Broken = "V-13i" /\ fault = "artifact")
           pass == P.state = "passed" \/ (Broken = "V-13j" /\ P.state = "cancelled")
                  \/ (Broken = "V-13k" /\ P.state = "stopping")
                  \/ (Broken = "V-13l" /\ P.state = "failed")
                  \/ (Broken = "V-13q" /\ P.state = "invalidated")
           promote == match /\ pass
       IN lc' = [lc EXCEPT !.prep.phase = 5, !.prep.fault = fault,
                           !.prep.landed = promote, !.prep.receipts = IF promote THEN 1 ELSE 0,
                           !.prep.jobs = IF promote /\ Broken # "V-13m" THEN 1 ELSE 2,
                           !.prep.starts = IF promote /\ Broken = "V-13p" THEN 2 ELSE P.starts,
                           !.prep.ack = IF promote THEN 1 ELSE 2]
    /\ UNCHANGED <<mode, sb>>

PrepRepeatLanding ==
    /\ mode = "preparation"
    /\ P.phase = 5
    /\ lc' = [lc EXCEPT !.prep.phase = 6,
                         !.prep.ack = IF Broken = "V-13n" THEN 3 ELSE P.ack,
                         !.prep.receipts = IF Broken = "V-13o" THEN 2 ELSE P.receipts]
    /\ UNCHANGED <<mode, sb>>

PrepDone == mode = "preparation" /\ P.phase = 6 /\ UNCHANGED vars

(* One staged preparation with an independent owner and worker lifetime.
   stop is a request, never proof of exit. The first attempt may lose the
   activation race or fail. A later attempt rechecks the immutable request. *)
W == lc.worker
Causes == {"landing", "bootstrap", "pin", "prior", "status", "cancel", "valid", "other"}
Windows == {"before", "active", "activation", "failure", "exited"}
Requests == {"exact", "foreign", "untrusted", "changed"}

WorkerAdmission(cause, window, request) ==
    /\ mode = "preemption"
    /\ W.phase = 0
    /\ LET stop == (cause = "landing" /\ Broken # "V-15a")
                 \/ (cause = "bootstrap" /\ Broken # "V-15v")
                 \/ (cause = "pin" /\ Broken # "V-15b")
                 \/ (cause = "prior" /\ Broken # "V-15c")
                 \/ (cause = "status" /\ Broken # "V-15d")
                 \/ (cause = "cancel" /\ Broken # "V-15e")
                 \/ (cause = "valid" /\ Broken = "V-15f")
                 \/ (cause = "other" /\ Broken = "V-15g")
           launch == window # "before" \/ ~stop \/ Broken = "V-15h"
       IN lc' = [lc EXCEPT !.worker.phase = 1, !.worker.cause = cause,
           !.worker.window = window, !.worker.request = request,
           !.worker.stopping = stop, !.worker.launched = launch,
           !.worker.live = launch /\ window # "exited",
           !.worker.scratch = TRUE, !.worker.lease = TRUE]
    /\ UNCHANGED <<mode, sb>>

WorkerSignal ==
    /\ mode = "preemption"
    /\ W.phase = 1
    /\ LET trusted == W.request \in {"exact", "changed"}
                    \/ (W.request = "foreign" /\ Broken = "V-15i")
                    \/ (W.request = "untrusted" /\ Broken = "V-15j")
           signal == W.stopping /\ W.live /\ trusted /\ Broken # "V-15k"
       IN lc' = [lc EXCEPT !.worker.phase = 2,
           !.worker.stops = IF signal THEN 1 ELSE 0,
           !.worker.scratch = ~(signal /\ Broken = "V-15l"),
           !.worker.lease = ~(signal /\ Broken = "V-15m"),
           !.worker.claims = IF signal /\ Broken = "V-15n" THEN 1 ELSE 0]
    /\ UNCHANGED <<mode, sb>>

WorkerRetry ==
    /\ mode = "preemption"
    /\ W.phase = 2
    /\ LET missed == (W.window = "activation" /\ Broken # "V-15o")
                   \/ (W.window = "failure" /\ Broken # "V-15p")
           retry == W.stops = 1 /\ missed /\ (W.request = "exact" \/ Broken = "V-15q")
       IN lc' = [lc EXCEPT !.worker.phase = 3,
           !.worker.stops = IF retry THEN 2 ELSE W.stops]
    /\ UNCHANGED <<mode, sb>>

WorkerJoin ==
    /\ mode = "preemption"
    /\ W.phase = 3
    /\ lc' = [lc EXCEPT !.worker.phase = 4, !.worker.live = FALSE]
    /\ UNCHANGED <<mode, sb>>

WorkerCleanup ==
    /\ mode = "preemption"
    /\ W.phase = 4
    /\ lc' = [lc EXCEPT !.worker.phase = 5, !.worker.scratch = FALSE, !.worker.lease = FALSE]
    /\ UNCHANGED <<mode, sb>>

(* Even if the worker raced to success, the persisted stop wins. *)
WorkerFinish ==
    /\ mode = "preemption"
    /\ W.phase = 5
    /\ LET queued == W.cause \in {"landing", "bootstrap", "pin", "prior", "valid"}
       IN lc' = [lc EXCEPT !.worker.phase = 6,
           !.worker.passed = IF W.stopping THEN Broken = "V-15r" ELSE Broken # "V-15s",
           !.worker.claims = IF ~queued \/ Broken = "V-15t" THEN 0 ELSE IF Broken = "V-15u" THEN 2 ELSE 1]
    /\ UNCHANGED <<mode, sb>>

WorkerDone == mode = "preemption" /\ W.phase = 6 /\ UNCHANGED vars

(* Interrupted preparations may have been claimed before any request
   was staged. Unknown ownership never authorizes a stop. *)
WorkerRecovery(request, result) ==
    /\ mode = "recovery"
    /\ W.phase = 0
    /\ (request = "exact") = (result \in {"stopped", "failed"})
    /\ LET signal == (request = "exact" /\ Broken # "V-16a")
                  \/ (request = "foreign" /\ Broken = "V-16b")
                  \/ (request = "missing" /\ Broken = "V-16c")
           idle == (result = "idle" /\ Broken # "V-16d")
                \/ (result = "active" /\ Broken = "V-16e")
                \/ (result = "queued" /\ Broken = "V-16f")
                \/ (result = "unknown" /\ Broken = "V-16g")
           safe == IF signal THEN result = "stopped" \/ Broken = "V-16h" ELSE idle
       IN lc' = [lc EXCEPT !.worker.phase = 1, !.worker.request = request,
                          !.worker.window = result,
                          !.worker.stops = IF signal THEN 1 ELSE 0,
                          !.worker.scratch = ~safe /\ Broken # "V-16i",
                          !.worker.lease = ~safe /\ Broken # "V-16j"]
    /\ UNCHANGED <<mode, sb>>

RecoveryDone == mode = "recovery" /\ W.phase = 1 /\ UNCHANGED vars

(* =====================================================================
   INIT & NEXT
   ===================================================================== *)

Init ==
    /\ mode \in {"lifecycle", "sandbox", "verification", "preparation", "preemption", "recovery"}
    /\ lc = EmptyLifecycle
    /\ sb = EmptySandbox

Next ==
    \/ \E r \in Repos, nextRev \in LandedRevs, priorRev \in 0..2 : LcRecordLanding(r, nextRev, priorRev)
    \/ \E r \in Repos, k \in LandedRevs, pm \in BOOLEAN, dk \in DeployKinds : LcClaimLanded(r, k, pm, dk)
    \/ \E r \in Repos : LcClaimReview(r)
    \/ \E r \in Repos : LcFinishReview(r)
    \/ \E r \in Repos, k \in LandedRevs, v \in {"passed", "failed"}, a \in {"root", "builder"} :
        LcFinishLanded(r, k, v, a)
    \/ \E r \in Repos, k \in LandedRevs : LcRetryFailed(r, k)
    \/ LcCrashAndRestart
    \/ \E r \in Repos : LcGcPrune(r)
    \/ \E r \in Repos, basis \in {"exact_sealed", "review_or_stale", "digest_mismatch"} :
        LcPromote(r, basis)
    \/ LcDone
    \/ SbToggleBadDepSymlink
    \/ \E tk \in TargetKeys : SbMountAndStart(tk)
    \/ SbExecuteAndExit
    \/ SbDone
    \/ \E terminal \in Terminals, change \in Changes, current \in BOOLEAN :
         ObserveTerminal(terminal, change, current)
    \/ SignTerminal
    \/ AdmitTip
    \/ VerificationDone
    \/ PrepSubmit
    \/ PrepReplay
    \/ \E stop, speculative \in BOOLEAN : PrepClaim(stop, speculative)
    \/ \E result \in {"passed","failed","stopping","cancelled","invalidated"} : PrepFinish(result)
    \/ \E fault \in PrepFaults : PrepLand(fault)
    \/ PrepRepeatLanding
    \/ PrepDone
    \/ \E cause \in Causes, window \in Windows, request \in Requests :
         WorkerAdmission(cause, window, request)
    \/ WorkerSignal
    \/ WorkerRetry
    \/ WorkerJoin
    \/ WorkerCleanup
    \/ WorkerFinish
    \/ WorkerDone
    \/ \E request \in {"exact", "foreign", "missing"}, result \in {"idle", "active", "queued", "unknown", "stopped", "failed"} :
         WorkerRecovery(request, result)
    \/ RecoveryDone

Spec == Init /\ [][Next]_vars

(* =====================================================================
   SAFETY INVARIANTS (V-01..V-16)
   ===================================================================== *)

(* V-01: At most one Running job per repository (engine.rs::claim). *)
V01_SingleRunningPerRepo ==
    mode = "lifecycle" =>
        \A r \in Repos : LcActiveCount(lc, r) <= 1

(* V-02: Landed revisions form a contiguous chain with no gaps (engine.rs::check_history). *)
V02_ContinuousLandingJournal ==
    mode = "lifecycle" =>
        \A r \in Repos :
            /\ (lc.landed[r][1] => lc.landedPrior[r][1] = 0)
            /\ (lc.landed[r][2] => lc.landed[r][1] /\ lc.landedPrior[r][2] = 1)

(* V-03: Crash/restart never leaves a wedged Running job or orphaned target lease
   (engine.rs::reconcile, gc.rs::recover). *)
V03_RestartRecoveryAndLeaseReclaim ==
    mode = "lifecycle" =>
        /\ ~lc.crashedUnreconciled
        /\ \A r \in Repos : lc.leasedTarget[r] => LcHasRunning(lc, r)

(* V-04: Only root signs immutable receipts; only exact root-signed sealed landed
   evidence authorizes promotion (receipt.rs::verify, config.rs::publish_evidence). *)
V04_RootSignedExactEvidence ==
    mode = "lifecycle" =>
        /\ ~lc.receiptOverwritten
        /\ \A r \in Repos :
            /\ \A k \in LandedRevs : lc.receiptSigner[r][k] \in {"none", "root"}
            /\ lc.promotedRev[r] \in LandedRevs =>
                LET k == lc.promotedRev[r] IN
                /\ lc.promoted[r] = "exact_sealed"
                /\ lc.jobState[r][k] = "passed"
                /\ lc.receipt[r][k] = "exact_sealed"
                /\ lc.receiptSigner[r][k] = "root"

(* V-05: Target GC never removes a target directory while leased (gc.rs::prune). *)
V05_GcPreservesLeasedTarget ==
    mode = "lifecycle" =>
        \A r \in Repos : lc.leasedTarget[r] => lc.targetPresent[r]

(* V-06: Canonical sandbox mount destinations and build env never leak job_id or
   host target keys, so cache keys stay identical across jobs (runner.rs::SandboxPaths, step_env). *)
V06_CanonicalSandboxCacheInvariance ==
    mode = "sandbox" =>
        /\ (sb.mounted =>
            /\ sb.mountSrc = "canonical_src"
            /\ sb.mountCargoHome = "canonical_cargo"
            /\ sb.mountTarget = "canonical_target"
            /\ sb.envSccacheUds = "canonical_uds")
        /\ ((sb.firstCacheKey # EmptyKey /\ sb.secondCacheKey # EmptyKey)
            => sb.firstCacheKey = sb.secondCacheKey)

(* V-07: Immutable dependency stores are validated (no symlinks, no credentials),
   mounted read-only (no bulk copy), and never mutated by jobs (runner.rs::plan_dependencies). *)
V07_ReadOnlyDepIsolationNoBulkCopy ==
    mode = "sandbox" =>
        /\ ~sb.seedMutated
        /\ ~sb.pnpmDbSeedMutated
        /\ ~sb.exposedCreds
        /\ ~sb.acceptedSymlink
        /\ (sb.mounted => sb.depMode = "ro_bind")

(* V-08: Unpacked cargo/registry/src persists across jobs in the leased target
   while peer repository targets remain hidden behind tmpfs (runner.rs::sandbox). *)
V08_PersistentRegistrySrcAndPeerTargetIsolation ==
    mode = "sandbox" =>
        /\ ~sb.peerTargetVisible
        /\ (sb.nextJob > 2 => sb.secondUnpackSkipped)

(* V-09: Cargo target directory key depends only on (scope, Cargo.lock), never on
   policy_sha256 or commit SHA, so local-ci updates keep warm target caches (gc.rs::target). *)
V09_TargetKeyInvariantAcrossPolicyUpdates ==
    mode = "sandbox" =>
        ((sb.firstTargetDir # "none" /\ sb.secondTargetDir # "none")
            => sb.firstTargetDir = sb.secondTargetDir)

(* V-10: Smart diff-routed landed gate (omitting LOCAL_CI_FULL_GATE=1) is only permitted when
   prior_sha already has a root-signed exact sealed Pass under the exact same policy
   (engine.rs::prior_seal, runner.rs::step_env). The outer worker preserves
   validated rejection and stall codes. Invalid evidence is an infrastructure
   error (verdict.rs::record_exit, signed_verdict_reconciles_terminal_process_identity_and_cleanup). *)
V10_SmartGateRequiresPriorSamePolicyPass ==
    /\ (mode = "lifecycle" =>
        \A r \in Repos, k \in LandedRevs :
            lc.gateMode[r][k] = "smart" =>
                LcPriorSealValid(lc, r, k, lc.gatePolicyMatched[r][k]))
    /\ (mode = "verification" /\ Evidence.phase >= 2 =>
        /\ Evidence.signedPass = (Evidence.terminal = "pass")
        /\ Evidence.workerExit \in {0, 1, 2, 66}
        /\ (Evidence.workerExit = 0) = Evidence.signedPass
        /\ (Evidence.workerExit = 1) = (Evidence.terminal = "rejected")
        /\ (Evidence.workerExit = 66) = (Evidence.terminal = "stalled"))
    /\ (mode = "verification" /\ Evidence.phase >= 3 /\ ~PolicyChanged =>
        Evidence.reused = Evidence.signedPass)

(* V-11: Carrying forward root-owned sealed deploy artifacts (nothing or web) requires a
   valid prior sealed pass under the same policy and a build kind at least as strict as
   the monotonic deploy classification from the currently sealed tip (engine.rs::prior_seal,
   runner.rs::execute_in, runner.rs::seal). *)
V11_CarryForwardRequiresValidPriorAndMonotonicDeployKind ==
    mode = "lifecycle" =>
        \A r \in Repos, k \in LandedRevs :
            lc.builtKind[r][k] \in {"nothing", "web"} =>
                /\ LcPriorSealValid(lc, r, k, lc.gatePolicyMatched[r][k])
                /\ DeployRank(lc.builtKind[r][k]) >= DeployRank(lc.deployRequired[r][k])

(* V-12: A semantic policy change invalidates evidence. Only a current
   landing gets a new attempt, once, without another journal entry. *)
V12_CurrentTipPolicyRotation ==
    mode = "verification" /\ Evidence.phase >= 3 =>
        /\ (PolicyChanged => ~Evidence.reused)
        /\ Evidence.queued = (PolicyChanged /\ Evidence.current)
        /\ Evidence.attempt = (IF PolicyChanged /\ Evidence.current THEN 2 ELSE 1)
        /\ Evidence.landings = 1

(* V-13: prepare, inspect_candidate, prepared_landing, record_landing.
   The fallback queues a distinct ordinary job. It cannot publish the private
   receipt, even for one mismatched input. *)
V13_ExactPreparationPromotion ==
    mode = "preparation" =>
       /\ P.starts <= 1
       /\ (P.phase \in 1..4 => P.jobs = 1 /\ ~P.landed /\ P.receipts = 0)
       /\ (P.phase >= 5 =>
            /\ P.landed = (P.state = "passed" /\ P.fault = "none")
            /\ (P.landed => P.ack = 1 /\ P.jobs = 1 /\ P.starts = 1 /\ P.receipts = 1)
            /\ (~P.landed => P.ack = 2 /\ P.jobs = 2 /\ P.receipts = 0))

(* V-14: Engine::build derives the worker request marker from the job at
   staging. Promotion preserves the original request. The marker conveys
   cache isolation intent and does not participate in admission. *)
V14_StagingPreparationMarker ==
    /\ (mode = "lifecycle" => ~lc.preparing)
    /\ (mode = "preparation" => lc.preparing = (P.starts > 0))

(* V-15: record_landing, wake_queue, supervise_preparation, finish_verified.
   The signal is specific to the active job, even when a request changes
   between attempts. The scoped launcher owns both scratch and the lease. *)
V15_OnlyStopVerifiedStalePreparations ==
    mode = "preemption" /\ W.phase > 0 =>
        LET stale == W.cause \in {"landing", "bootstrap", "pin", "prior", "status", "cancel"}
            expected == stale /\ W.window \in {"active", "activation", "failure"}
                              /\ W.request \in {"exact", "changed"}
            repeat == W.phase >= 3 /\ W.window \in {"activation", "failure"} /\ W.request = "exact"
            advance == W.phase = 6 /\ W.cause \in {"landing", "bootstrap", "pin", "prior", "valid"}
        IN /\ W.stopping = stale
           /\ W.launched = ~(stale /\ W.window = "before")
           /\ W.stops = (IF ~expected \/ W.phase = 1 THEN 0 ELSE IF repeat THEN 2 ELSE 1)
           /\ (W.live => W.scratch /\ W.lease /\ W.claims = 0)
           /\ W.scratch = (W.phase < 5)
           /\ W.lease = (W.phase < 5)
           /\ W.passed = (W.phase = 6 /\ ~stale)
           /\ W.claims = (IF advance THEN 1 ELSE 0)

(* V-16: reconcile and quiesce_interrupted cannot signal an unidentified
   job or clean up before a successful stop or confirmed idle unit. *)
V16_InterruptedPreparationRecovery ==
    mode = "recovery" /\ W.phase = 1 =>
        LET verified == W.request = "exact"
            blocked == IF verified THEN W.window = "failed" ELSE W.window # "idle"
        IN /\ W.stops = (IF verified THEN 1 ELSE 0)
           /\ W.scratch = blocked
           /\ W.lease = blocked

========================================================================
