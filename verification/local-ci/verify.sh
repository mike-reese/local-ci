#!/usr/bin/env bash
# Formal verification runner for local-ci (V-01..V-16).
# Conventions:
#   - EVERYSTATE resolution (env -> PATH -> mise shims -> /usr/local/lib/local-ci/tools/bin -> ~/.cargo/bin)
#   - clean env invocation with EVERYSTATE_STEP_CACHE=off default and explicit -workers
#   - hard state-space budget enforcement (250,000 generated / 60,000 distinct, optional cfg directive)
#   - auto-discovered Broken = "V-NNx" mutations isolated to their single V<NN>_* rule
#   - explicit pass / caught / MISSED / WRONG / FAIL reporting
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
SPECS=(
    "LocalCi:$HERE/LocalCi.tla:$HERE/LocalCi.cfg"
    "DeliveryPlanes:$HERE/DeliveryPlanes.tla:$HERE/DeliveryPlanes.cfg"
)

MAX_GENERATED=250000
MAX_DISTINCT=60000
EXPECTED_VERSION="everystate 0.4.1"
STEP_CACHE="${EVERYSTATE_STEP_CACHE:-off}"
WORKERS="${EVERYSTATE_WORKERS:-1}"

CHECK_BROKEN=1
AUDIT_VERIFIERS=0
for arg in "$@"; do
    case "$arg" in
        --fast) CHECK_BROKEN=0 ;;
        --check-broken) CHECK_BROKEN=1 ;;
        --audit-verifiers|--rust-bindings) AUDIT_VERIFIERS=1 ;;
        -h|--help)
            cat <<'USAGE'
usage: verification/local-ci/verify.sh [--fast | --check-broken] [--audit-verifiers]
  --check-broken     verify reference model, state-space budget, and every embedded Broken="V-NNx" variant (default)
  --fast             verify reference model and state-space budget only
  --audit-verifiers  also run the bound local-ci Rust property and bwrap integration tests (--rust-bindings alias)

env:
  EVERYSTATE             path to everystate binary (default: PATH, mise shims, tools/bin, ~/.cargo/bin)
  EVERYSTATE_STEP_CACHE  step cache mode passed to everystate (default: off)
  EVERYSTATE_WORKERS     worker count passed to everystate -workers (default: 1)
USAGE
            exit 0
            ;;
        *)
            echo "verify.sh: unknown option $arg" >&2
            exit 2
            ;;
    esac
done

[[ "$WORKERS" =~ ^[1-9][0-9]*$ ]] || {
    echo "verify.sh: EVERYSTATE_WORKERS must be a positive integer, got '$WORKERS'" >&2
    exit 2
}

find_everystate() {
    if [[ -n "${EVERYSTATE:-}" ]]; then
        [[ -x "$EVERYSTATE" ]] && { printf '%s\n' "$EVERYSTATE"; return 0; }
        return 1
    fi
    for candidate in \
        "$(command -v everystate 2>/dev/null || true)" \
        "$HOME/.local/share/mise/shims/everystate" \
        "/usr/local/lib/local-ci/tools/bin/everystate" \
        "$HOME/.cargo/bin/everystate"; do
        if [[ -n "$candidate" && -x "$candidate" ]]; then
            printf '%s\n' "$candidate"
            return 0
        fi
    done
    return 1
}

EVERYSTATE_BIN="$(find_everystate)" || {
    echo "verify.sh: need everystate ($EXPECTED_VERSION); install with cargo install everystate" >&2
    exit 2
}
ACTUAL_VERSION="$(env -i "$EVERYSTATE_BIN" --version)"
if [[ "$ACTUAL_VERSION" != "$EXPECTED_VERSION" ]]; then
    echo "verify.sh: expected '$EXPECTED_VERSION', got '$ACTUAL_VERSION'" >&2
    exit 2
fi
command -v jq >/dev/null 2>&1 || { echo "verify.sh: jq is required" >&2; exit 2; }

parse_budget() {
    local cfg=$1 count=0 line gen dist reason
    while IFS= read -r line; do
        [[ "$line" == *"formal-budget:"* ]] || continue
        count=$((count + 1))
        if (( count > 1 )); then
            echo "verify.sh: duplicate formal-budget directive in $cfg" >&2
            exit 2
        fi
        if [[ "$line" =~ ^\\\*[[:space:]]*formal-budget:[[:space:]]+generated=([1-9][0-9]*)[[:space:]]+distinct=([1-9][0-9]*)[[:space:]]+reason=([^[:space:]].*)$ ]]; then
            gen="${BASH_REMATCH[1]}"
            dist="${BASH_REMATCH[2]}"
            reason="${BASH_REMATCH[3]}"
            if (( dist > gen )); then
                echo "verify.sh: invalid formal-budget directive: distinct ($dist) exceeds generated ($gen)" >&2
                exit 2
            fi
            MAX_GENERATED="$gen"
            MAX_DISTINCT="$dist"
        else
            echo "verify.sh: invalid formal-budget directive '$line'; expected '\\* formal-budget: generated=<N> distinct=<M> reason=<why>'" >&2
            exit 2
        fi
    done < "$cfg"
}

run_everystate() {
    local spec=$1 cfg=$2
    env -i EVERYSTATE_STEP_CACHE="$STEP_CACHE" \
        "$EVERYSTATE_BIN" -workers "$WORKERS" -json -config "$cfg" "$spec"
}

started_at=$(date +%s)
passed_models=0
caught=0
failed=0
total_gen=0
total_dist=0
tmp_dir=""
if (( CHECK_BROKEN == 1 )); then
    tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/local-ci-formal.XXXXXXXX")"
    trap 'rm -rf -- "$tmp_dir"' EXIT
fi

for entry in "${SPECS[@]}"; do
    IFS=':' read -r model_name spec_path cfg_path <<<"$entry"
    MAX_GENERATED=250000
    MAX_DISTINCT=60000
    parse_budget "$cfg_path"

    set +e
    ref_json="$(run_everystate "$spec_path" "$cfg_path" 2>&1)"
    ref_rc=$?
    set -e
    if (( ref_rc != 0 )); then
        echo "FAIL local_ci ${model_name} (rc=$ref_rc): $ref_json" >&2
        exit 1
    fi
    ref_status="$(jq -r '.status' <<<"$ref_json")"
    ref_gen="$(jq -r '.generated' <<<"$ref_json")"
    ref_dist="$(jq -r '.distinct' <<<"$ref_json")"

    if [[ "$ref_status" != "ok" ]]; then
        echo "FAIL local_ci ${model_name}: $ref_json" >&2
        exit 1
    fi
    if (( ref_gen > MAX_GENERATED || ref_dist > MAX_DISTINCT )); then
        echo "FAIL local_ci ${model_name}: state-space budget exceeded: generated=$ref_gen (max $MAX_GENERATED), distinct=$ref_dist (max $MAX_DISTINCT)." >&2
        exit 1
    fi
    echo "pass local_ci ${model_name} (generated=$ref_gen, distinct=$ref_dist)"
    passed_models=$((passed_models + 1))
    total_gen=$((total_gen + ref_gen))
    total_dist=$((total_dist + ref_dist))

    if (( CHECK_BROKEN == 1 )); then
        mapfile -t variants < <(grep -oE 'Broken[[:space:]]*=[[:space:]]*"V-[0-9]{2,}[a-z]"' "$spec_path" | sed -E 's/.*"([^"]+)"/\1/' | LC_ALL=C sort -u)
        mapfile -t inverted_variants < <(grep -oE 'Broken[[:space:]]*#[[:space:]]*"V-[0-9]{2,}[a-z]"' "$spec_path" | sed -E 's/.*"([^"]+)"/\1/' | LC_ALL=C sort -u)
        mapfile -t all_variants < <(printf '%s\n' "${variants[@]}" "${inverted_variants[@]}" | awk 'NF' | LC_ALL=C sort -u)

        if (( ${#all_variants[@]} == 0 )); then
            echo "FAIL local_ci ${model_name}: no embedded Broken=\"V-NNx\" variants found in $spec_path" >&2
            exit 1
        fi

        for vid in "${all_variants[@]}"; do
            num="${vid#V-}"
            num="${num%%[!0-9]*}"
            expected_inv="$(awk -v prefix="V${num}_" '$1 ~ ("^" prefix) { print $1 }' "$cfg_path")"
            inv_count="$(awk 'NF' <<<"$expected_inv" | wc -l)"
            if (( inv_count != 1 )); then
                echo "FAIL local_ci ${vid}: WRONG expected exactly one rule matching V${num}_* in $cfg_path (found $inv_count)" >&2
                failed=$((failed + 1))
                continue
            fi
            vcfg="$tmp_dir/${model_name}-${vid}.cfg"
            awk -v vid="$vid" -v inv="$expected_inv" '
                /^INVARIANTS/ { in_inv = 1; next }
                in_inv && /^[[:space:]]+V[0-9]+_/ { next }
                in_inv { in_inv = 0 }
                { gsub(/Broken = "none"/, "Broken = \"" vid "\""); print }
                END { print "INVARIANTS"; print "    " inv }
            ' "$cfg_path" > "$vcfg"

            set +e
            out="$(run_everystate "$spec_path" "$vcfg" 2>&1)"
            rc=$?
            set -e
            violated="$(jq -r '.name // ""' <<<"$out" 2>/dev/null || true)"
            if (( rc == 0 )); then
                echo "FAIL local_ci ${vid}: MISSED broken variant passed" >&2
                failed=$((failed + 1))
            elif (( rc == 12 )) && [[ "$violated" == "$expected_inv" ]]; then
                echo "caught local_ci ${vid} (${expected_inv})"
                caught=$((caught + 1))
            else
                echo "FAIL local_ci ${vid}: WRONG expected rc=12 invariant=${expected_inv}, got rc=${rc} name=${violated} output=${out}" >&2
                failed=$((failed + 1))
            fi
        done
    fi
done

if (( failed > 0 )); then
    elapsed=$(( $(date +%s) - started_at ))
    echo "verify: local_ci: $passed_models pass, $caught caught, 0 expected-fail, $failed FAIL; ${elapsed}s" >&2
    exit 1
fi

rust_pass=0
if (( AUDIT_VERIFIERS == 1 )); then
    (
        cd "$REPO"
        cargo test --locked --lib \
            property_sandbox_and_env_are_invariant_across_jobs_and_host_paths
        cargo test --locked --lib \
            bwrap_jobs_share_canonical_paths_ro_deps_and_hit_cargo_cache
        cargo test --locked --lib \
            contiguous_prior_pass_enables_smart_gate_and_sealed_artifact_carry_forward
        cargo test --locked --lib \
            classify_deploy_paths_matches_fail_closed_rules
        cargo test --locked --lib -- \
            runner_upgrade_preserves_the_signed_policy_and_rotation_requeues_once \
            rotating_the_current_policy_never_requeues_historical_main \
            policy_hash_tracks_committed_graph_and_config_but_ignores_unrelated_source \
            signed_verdict_reconciles_terminal_process_identity_and_cleanup \
            malformed_or_mismatched_envelopes_never_authorize_a_pass \
            zero_exit_without_exact_success_and_missing_verdict_both_fail \
            prior_version_signatures_preserve_exact_payload_bytes \
            smart_gate_never_falls_back_to_an_older_pass_after_a_retry \
            prepare_replays_lost_ack_and_promotes_one_exact_job_after_restart \
            prepare_key_is_bound_to_commit_ref_base_lane_and_attempt \
            prepare_running_cancellation_cannot_ack_or_publish_before_cleanup \
            prepare_falls_back_on_stale_policy_prior_pin_or_malformed_proof \
            prepare_reports_verified_failure_and_never_reuses_a_failed_attempt \
            prepare_prioritizes_required_jobs_and_holds_a_stale_runner_until_cleanup \
            prepare_concurrent_submissions_and_interrupted_publication_preserve_exact_receipt \
            prepare_worker_request_marks_only_unpromoted_candidates \
            prepare_required_admission_only_invalidates_a_stale_preparation \
            prepare_stop_retries_until_exit_without_early_cleanup_or_receipt \
            prepare_stop_never_signals_unverified_or_unlaunched_work \
            cancelled_build_reaps_descendants_and_releases_scratch_and_target \
            prepare_bootstrap_changes_the_prior_even_at_the_same_base \
            prepare_recovery_requires_a_verified_stop_or_confirmed_idle_unit
    )
    rust_pass=26
fi

elapsed=$(( $(date +%s) - started_at ))
echo "verify: local_ci: $((passed_models + rust_pass)) pass, $caught caught, 0 expected-fail, 0 FAIL; ${elapsed}s (generated=$total_gen, distinct=$total_dist)"
