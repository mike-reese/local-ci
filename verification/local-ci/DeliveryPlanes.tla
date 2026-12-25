------------------------- MODULE DeliveryPlanes -------------------------
(* Formal state machine of ADR-06, ADR-07 & ADR-08 delivery planes (V-17..V-23).
   Tagged-sum mode splits four orthogonal planes without Cartesian blowup:
     1. mode = "conveyor": Plane 1 conveyor-belt auto-supersede on same
        (task, branch), cancel worktree preservation, and safe terminal-lineage
        worktree GC (src/land.rs, src/wt.rs, src/store.rs).
     2. mode = "breaker": ReleaseBreaker footprint fencing and Plane 2
        release lifecycle clearing the breaker ONLY on `live`.
     3. mode = "zero_amp": ADR-07 zero-amplification read isolation proving
        read-only status/list/subscribe queries emit zero DB rows/events and
        maintain a strict 1:1 edge-to-event ratio.
     4. mode = "handshake": Plane 1 WAL `publishing` intent persistence,
        `--force-with-lease` CAS push, and idempotent startup crash-recovery
        comparing `origin/main` vs `(base, candidate)` (src/engine/planes.rs). *)
EXTENDS Naturals

CONSTANT Broken

(* Canonical state sets synchronized 1:1 with Rust enums & local-ci-machines.v1.json *)
Plane1States == {
    "queued", "integrating", "verifying", "publishing",
    "landed", "quarantined", "superseded", "cancelled", "escalated"
}

Plane2States == {
    "coalescing", "building", "rehearsing", "diffing",
    "cutting_over", "live", "failed", "reverted", "superseded"
}

LeaseStates == {
    "active", "reclaiming", "retained_dirty", "reaped"
}

EmptyConveyor ==
    [s1 |-> "none",
     s2 |-> "none",
     s2Supersedes |-> 0,
     leaseState |-> "active",
     leaseCancelled |-> FALSE,
     worktreePresent |-> TRUE,
     commitsPresent |-> TRUE,
     terminalShaSet |-> FALSE,
     headMatchesTerminal |-> FALSE,
     dirty |-> FALSE,
     cwdHeld |-> FALSE,
     isPlane2 |-> TRUE,
     deployState |-> "pending",
     reapedWhileCancelled |-> FALSE,
     reapedUnsafely |-> FALSE]

EmptyBreaker ==
    [breakerActive |-> FALSE,
     admittedUnfixedTouch |-> FALSE,
     fixSubmitted |-> FALSE,
     fixLanded |-> FALSE,
     releaseStage |-> "none",
     clearedAtStage |-> "none"]

EmptyZeroAmp ==
    [edgeCount |-> 0,
     eventSeq |-> 0,
     readCount |-> 0,
     readWrites |-> 0]

EmptyHandshake ==
    [walState |-> "none",
     walBase |-> 0,
     walCandidate |-> 0,
     remoteMain |-> 0,
     localMain |-> 0,
     receiptRecorded |-> FALSE,
     crashed |-> FALSE,
     reconciled |-> FALSE,
     advancedWithoutWal |-> FALSE,
     casViolated |-> FALSE,
     splitBrainFinal |-> FALSE]

VARIABLES mode, cv, br, za, hs
vars == <<mode, cv, br, za, hs>>

(* =====================================================================
   MODE 1: CONVEYOR BELT & SAFE WORKTREE REAPING (V-17, V-18, V-19)
   ===================================================================== *)

CvSubmitFirst(isP2) ==
    /\ mode = "conveyor"
    /\ cv.s1 = "none"
    /\ isP2 \in BOOLEAN
    /\ cv' = [cv EXCEPT
        !.s1 = "queued",
        !.isPlane2 = isP2,
        !.deployState = IF isP2 THEN "pending" ELSE "not_applicable"]
    /\ UNCHANGED <<mode, br, za, hs>>

CvSubmitSecondSameTaskBranch ==
    /\ mode = "conveyor"
    /\ cv.s1 = "queued"
    /\ cv.s2 = "none"
    /\ IF Broken = "V-17a"
       THEN cv' = [cv EXCEPT !.s2 = "queued", !.s2Supersedes = 0]
       ELSE cv' = [cv EXCEPT !.s1 = "superseded", !.s2 = "queued", !.s2Supersedes = 1]
    /\ UNCHANGED <<mode, br, za, hs>>

CvCancelActive ==
    /\ mode = "conveyor"
    /\ (cv.s1 = "queued" \/ cv.s2 = "queued")
    /\ IF cv.s2 = "queued"
       THEN cv' = [cv EXCEPT !.s2 = "cancelled", !.leaseCancelled = TRUE]
       ELSE cv' = [cv EXCEPT !.s1 = "cancelled", !.leaseCancelled = TRUE]
    /\ UNCHANGED <<mode, br, za, hs>>

CvAdvanceActive ==
    /\ mode = "conveyor"
    /\ (cv.s1 \in {"queued", "integrating", "verifying", "publishing"}
        \/ cv.s2 \in {"queued", "integrating", "verifying", "publishing"})
    /\ LET NextP1(st) ==
            IF st = "queued" THEN "integrating"
            ELSE IF st = "integrating" THEN "verifying"
            ELSE IF st = "verifying" THEN "publishing"
            ELSE "landed"
       IN IF cv.s2 \in {"queued", "integrating", "verifying", "publishing"}
          THEN LET nxt == NextP1(cv.s2)
               IN cv' = [cv EXCEPT
                    !.s2 = nxt,
                    !.terminalShaSet = (nxt = "landed"),
                    !.headMatchesTerminal = (nxt = "landed")]
          ELSE LET nxt == NextP1(cv.s1)
               IN cv' = [cv EXCEPT
                    !.s1 = nxt,
                    !.terminalShaSet = (nxt = "landed"),
                    !.headMatchesTerminal = (nxt = "landed")]
    /\ UNCHANGED <<mode, br, za, hs>>

CvDeployLive ==
    /\ mode = "conveyor"
    /\ cv.isPlane2
    /\ (cv.s1 = "landed" \/ cv.s2 = "landed")
    /\ cv.deployState = "pending"
    /\ cv' = [cv EXCEPT !.deployState = "live"]
    /\ UNCHANGED <<mode, br, za, hs>>

CvSetWorktreeCondition(d, h, headOk) ==
    /\ mode = "conveyor"
    /\ cv.leaseState # "reaped"
    /\ d \in BOOLEAN
    /\ h \in BOOLEAN
    /\ headOk \in BOOLEAN
    /\ (cv.terminalShaSet \/ headOk = FALSE)
    /\ cv' = [cv EXCEPT
        !.dirty = d,
        !.cwdHeld = h,
        !.headMatchesTerminal = headOk,
        !.leaseState = IF d THEN "retained_dirty" ELSE cv.leaseState]
    /\ UNCHANGED <<mode, br, za, hs>>

CvWtGcReap ==
    /\ mode = "conveyor"
    /\ cv.leaseState \in {"active", "retained_dirty"}
    /\ LET safeCancel == ~cv.leaseCancelled
           safeLineage == cv.terminalShaSet /\ cv.headMatchesTerminal /\ (~cv.isPlane2 \/ cv.deployState = "live")
           safeEnv == ~cv.dirty /\ ~cv.cwdHeld
       IN /\ (safeCancel /\ safeLineage /\ safeEnv)
             \/ (Broken = "V-18a" /\ cv.leaseCancelled /\ safeEnv)
             \/ (Broken = "V-19a" /\ safeCancel /\ ~safeLineage /\ safeEnv)
             \/ (Broken = "V-19b" /\ safeCancel /\ safeLineage /\ ~safeEnv)
          /\ cv' = [cv EXCEPT
                !.leaseState = "reaped",
                !.worktreePresent = FALSE,
                !.reapedWhileCancelled = ~safeCancel,
                !.reapedUnsafely = safeCancel /\ ~(safeLineage /\ safeEnv)]
    /\ UNCHANGED <<mode, br, za, hs>>

(* =====================================================================
   MODE 2: RELEASE BREAKER FENCING & LIVE-ONLY CLEARING (V-20)
   ===================================================================== *)

BrTrip ==
    /\ mode = "breaker"
    /\ ~br.breakerActive
    /\ br.releaseStage = "none"
    /\ br' = [br EXCEPT !.breakerActive = TRUE]
    /\ UNCHANGED <<mode, cv, za, hs>>

BrSubmitNormalTouchingFootprint ==
    /\ mode = "breaker"
    /\ br.breakerActive
    /\ Broken = "V-20a"
    /\ ~br.admittedUnfixedTouch
    /\ br' = [br EXCEPT !.admittedUnfixedTouch = TRUE]
    /\ UNCHANGED <<mode, cv, za, hs>>

BrSubmitFix ==
    /\ mode = "breaker"
    /\ br.breakerActive
    /\ ~br.fixSubmitted
    /\ br' = [br EXCEPT !.fixSubmitted = TRUE]
    /\ UNCHANGED <<mode, cv, za, hs>>

BrLandFixAndStartRelease ==
    /\ mode = "breaker"
    /\ br.fixSubmitted
    /\ ~br.fixLanded
    /\ br' = [br EXCEPT !.fixLanded = TRUE, !.releaseStage = "coalescing"]
    /\ UNCHANGED <<mode, cv, za, hs>>

BrAdvanceRelease(nextStage) ==
    /\ mode = "breaker"
    /\ br.releaseStage \in {"coalescing", "building", "rehearsing", "diffing", "cutting_over"}
    /\ ( (br.releaseStage = "coalescing" /\ nextStage \in {"building", "failed"})
      \/ (br.releaseStage = "building" /\ nextStage \in {"rehearsing", "failed"})
      \/ (br.releaseStage = "rehearsing" /\ nextStage \in {"diffing", "failed"})
      \/ (br.releaseStage = "diffing" /\ nextStage \in {"cutting_over", "failed"})
      \/ (br.releaseStage = "cutting_over" /\ nextStage \in {"live", "reverted", "failed"}) )
    /\ LET clearNow ==
            (nextStage = "live") \/ (Broken = "V-20b" /\ nextStage = "rehearsing")
       IN br' = [br EXCEPT
            !.releaseStage = nextStage,
            !.breakerActive = IF clearNow THEN FALSE ELSE br.breakerActive,
            !.clearedAtStage = IF clearNow THEN nextStage ELSE br.clearedAtStage]
    /\ UNCHANGED <<mode, cv, za, hs>>

(* =====================================================================
   MODE 3: ZERO-AMPLIFICATION READ ISOLATION (V-21)
   ===================================================================== *)

ZaMutateEdge ==
    /\ mode = "zero_amp"
    /\ za.edgeCount < 3
    /\ za' = [za EXCEPT !.edgeCount = za.edgeCount + 1, !.eventSeq = za.eventSeq + 1]
    /\ UNCHANGED <<mode, cv, br, hs>>

ZaReadOnlyQuery ==
    /\ mode = "zero_amp"
    /\ za.readCount < 3
    /\ IF Broken = "V-21a"
       THEN za' = [za EXCEPT
            !.readCount = za.readCount + 1,
            !.eventSeq = za.eventSeq + 1,
            !.readWrites = za.readWrites + 1]
       ELSE za' = [za EXCEPT !.readCount = za.readCount + 1]
    /\ UNCHANGED <<mode, cv, br, hs>>

(* =====================================================================
   MODE 4: HANDSHAKE WAL PUBLISHING, CAS PUSH & CRASH RECOVERY (V-22, V-23)
   ===================================================================== *)

HsPersistWalIntent ==
    /\ mode = "handshake"
    /\ ~hs.crashed
    /\ hs.walState = "none"
    /\ hs' = [hs EXCEPT
        !.walState = "publishing",
        !.walBase = 0,
        !.walCandidate = 1]
    /\ UNCHANGED <<mode, cv, br, za>>

HsConcurrentRemoteAdvance ==
    /\ mode = "handshake"
    /\ hs.remoteMain = 0
    /\ hs.walState \in {"none", "publishing"}
    /\ hs' = [hs EXCEPT !.remoteMain = 2]
    /\ UNCHANGED <<mode, cv, br, za>>

HsCasPushRemote ==
    /\ mode = "handshake"
    /\ ~hs.crashed
    /\ hs.remoteMain # 1
    /\ ( (hs.walState = "publishing" /\ hs.remoteMain = hs.walBase)
      \/ (Broken = "V-22a" /\ hs.walState = "none" /\ hs.remoteMain = 0)
      \/ (Broken = "V-22b" /\ hs.walState = "publishing" /\ hs.remoteMain = 2) )
    /\ hs' = [hs EXCEPT
        !.remoteMain = 1,
        !.advancedWithoutWal = hs.advancedWithoutWal \/ (hs.walState # "publishing"),
        !.casViolated = hs.casViolated \/ (hs.remoteMain # hs.walBase)]
    /\ UNCHANGED <<mode, cv, br, za>>

HsFastForwardLocal ==
    /\ mode = "handshake"
    /\ ~hs.crashed
    /\ hs.walState = "publishing"
    /\ hs.remoteMain = hs.walCandidate
    /\ hs.localMain = hs.walBase
    /\ hs' = [hs EXCEPT !.localMain = hs.walCandidate]
    /\ UNCHANGED <<mode, cv, br, za>>

HsFinalizeLanded ==
    /\ mode = "handshake"
    /\ ~hs.crashed
    /\ hs.walState = "publishing"
    /\ hs.remoteMain = hs.walCandidate
    /\ hs.localMain = hs.walCandidate
    /\ hs' = [hs EXCEPT
        !.receiptRecorded = TRUE,
        !.walState = "landed"]
    /\ UNCHANGED <<mode, cv, br, za>>

HsCrashDuringPublishing ==
    /\ mode = "handshake"
    /\ ~hs.crashed
    /\ hs.walState = "publishing"
    /\ hs' = [hs EXCEPT !.crashed = TRUE]
    /\ UNCHANGED <<mode, cv, br, za>>

HsRecoverFromWal ==
    /\ mode = "handshake"
    /\ hs.crashed
    /\ hs.walState = "publishing"
    /\ IF hs.remoteMain = hs.walCandidate
       THEN IF Broken = "V-23a"
            THEN hs' = [hs EXCEPT
                !.walState = "aborted",
                !.crashed = FALSE,
                !.reconciled = TRUE,
                !.splitBrainFinal = TRUE]
            ELSE hs' = [hs EXCEPT
                !.localMain = hs.walCandidate,
                !.receiptRecorded = TRUE,
                !.walState = "landed",
                !.crashed = FALSE,
                !.reconciled = TRUE]
       ELSE IF hs.remoteMain = hs.walBase
       THEN IF Broken = "V-23b"
            THEN hs' = [hs EXCEPT
                !.walState = "landed",
                !.crashed = FALSE,
                !.reconciled = TRUE,
                !.splitBrainFinal = TRUE]
            ELSE hs' = [hs EXCEPT
                !.walState = "aborted",
                !.crashed = FALSE,
                !.reconciled = TRUE]
       ELSE hs' = [hs EXCEPT
            !.walState = "aborted",
            !.crashed = FALSE,
            !.reconciled = TRUE]
    /\ UNCHANGED <<mode, cv, br, za>>

(* =====================================================================
   SPECIFICATION & INVARIANTS
   ===================================================================== *)

DoneStutter == UNCHANGED vars

Init ==
    /\ mode \in {"conveyor", "breaker", "zero_amp", "handshake"}
    /\ cv = EmptyConveyor
    /\ br = EmptyBreaker
    /\ za = EmptyZeroAmp
    /\ hs = EmptyHandshake

Next ==
    \/ (\E isP2 \in BOOLEAN : CvSubmitFirst(isP2))
    \/ CvSubmitSecondSameTaskBranch
    \/ CvCancelActive
    \/ CvAdvanceActive
    \/ CvDeployLive
    \/ (\E d \in BOOLEAN, h \in BOOLEAN, ok \in BOOLEAN : CvSetWorktreeCondition(d, h, ok))
    \/ CvWtGcReap
    \/ BrTrip
    \/ BrSubmitNormalTouchingFootprint
    \/ BrSubmitFix
    \/ BrLandFixAndStartRelease
    \/ (\E nxt \in Plane2States : BrAdvanceRelease(nxt))
    \/ ZaMutateEdge
    \/ ZaReadOnlyQuery
    \/ HsPersistWalIntent
    \/ HsConcurrentRemoteAdvance
    \/ HsCasPushRemote
    \/ HsFastForwardLocal
    \/ HsFinalizeLanded
    \/ HsCrashDuringPublishing
    \/ HsRecoverFromWal
    \/ DoneStutter

Spec == Init /\ [][Next]_vars

(* V-17: Submitting a second revision for the same (task, branch) atomically
   supersedes any prior queued submission with explicit supersedes linkage. *)
V17_AutoSupersedeSameTaskBranch ==
    mode = "conveyor" =>
        /\ ~(cv.s1 = "queued" /\ cv.s2 = "queued")
        /\ (cv.s2 # "none" => cv.s1 = "superseded" /\ cv.s2Supersedes = 1)

(* V-18: Cancelling a submission NEVER auto-reaps its worktree or deletes commits. *)
V18_CancelNeverAutoReapsWorktree ==
    mode = "conveyor" =>
        /\ ~cv.reapedWhileCancelled
        /\ (cv.leaseCancelled => cv.leaseState # "reaped" /\ cv.worktreePresent /\ cv.commitsPresent)

(* V-19: Terminal-lineage wt gc only reaps when HEAD==terminal_sha, clean,
   zero live cwd holders, and Plane 2 deploy_state == live. *)
V19_SafeTerminalLineageReap ==
    mode = "conveyor" => ~cv.reapedUnsafely

(* V-20: Active ReleaseBreaker fences overlapping normal submissions and
   clears ONLY when the fixing release reaches `live`. *)
V20_ReleaseBreakerFenceAndLiveClearOnly ==
    mode = "breaker" =>
        /\ ~br.admittedUnfixedTouch
        /\ (br.clearedAtStage # "none" => br.clearedAtStage = "live" /\ ~br.breakerActive)

(* V-21: Read-only status/list/subscribe queries emit zero DB rows/events and
   preserve exact 1:1 edge-to-event cardinality. *)
V21_ZeroAmplificationReadIsolation ==
    mode = "zero_amp" =>
        /\ za.readWrites = 0
        /\ za.eventSeq = za.edgeCount

(* V-22: Plane 1 publishing WAL intent MUST be persisted before advancing refs,
   and remote --force-with-lease CAS MUST NEVER overwrite a concurrent advance. *)
V22_PublishingWalBeforeCasAdvance ==
    mode = "handshake" =>
        /\ ~hs.advancedWithoutWal
        /\ ~hs.casViolated

(* V-23: Startup crash-recovery from `publishing` WAL converges idempotently
   with zero split-brain: landed iff remote & local match candidate with receipt,
   aborted only when remote never accepted candidate. *)
V23_HandshakeCrashRecoveryIdempotence ==
    mode = "handshake" =>
        /\ ~hs.splitBrainFinal
        /\ (hs.walState = "landed" =>
            hs.remoteMain = hs.walCandidate
            /\ hs.localMain = hs.walCandidate
            /\ hs.receiptRecorded)
        /\ (hs.walState = "aborted" => hs.remoteMain # hs.walCandidate)

=============================================================================
