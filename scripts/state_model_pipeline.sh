#!/usr/bin/env bash
# Reproducible stateful model pipeline driver.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

UV="${UV:-/opt/homebrew/bin/uv}"
GO="${GO:-go}"
PY="${PYTHON:-python3}"
PY_ML=("$UV" run --with numpy --with scikit-learn python3)

DATASETS_DIR="${SECVEC_DATASETS_DIR:-$ROOT/examples/datasets}"
DATA_DIR="${SECVEC_CLUSTER_DATA:-/tmp/secvec-cluster-data}"
OUT_DIR="${SECVEC_CANDIDATE_DIR:-/tmp/secvec-cluster-v2}"
CANDIDATE_MODEL="$OUT_DIR/candidate_state_cluster.svhf"
REPORT_JSON="$OUT_DIR/report.json"
GOLDEN_BIN="$OUT_DIR/golden_val.bin"
RECEIPT_JSON="$OUT_DIR/receipt.json"
BASELINE_MODEL="$ROOT/assets/state_cluster.svhf"

log() { printf '[state-model] %s\n' "$*" >&2; }

run_compose() {
  mkdir -p "$DATA_DIR"
  "$GO" run -tags minirehs_regions ./cmd/secvec-cluster-train \
    -mode compose -out "$DATA_DIR" -datasets "$DATASETS_DIR"
}

run_extract() {
  "$GO" run -tags minirehs_regions ./cmd/secvec-cluster-train \
    -mode extract -out "$DATA_DIR"
}

ensure_corpora() {
  local corpora="$ROOT/.cache/corpora"
  if [[ ! -s "$corpora/payload_extra_clean.jsonl" || ! -s "$corpora/http_flow_deep.jsonl" ]]; then
    log "deep-mined corpora missing; running secvec-clean -mode mine-deep -custom-only"
    "$GO" run ./cmd/secvec-clean -repo "$ROOT" -cache-dir "$corpora" \
      -mode mine-deep -custom-only -offline
  fi
}

fit_candidate() {
  mkdir -p "$OUT_DIR"
  "${PY_ML[@]}" cmd/secvec-cluster-train/fit.py "$DATA_DIR" "$CANDIDATE_MODEL" \
    --report "$REPORT_JSON" --golden "$GOLDEN_BIN" --receipt "$RECEIPT_JSON" "$@"
}

cmd_prepare() {
  ensure_corpora
  run_compose
}

cmd_train() {
  run_compose
  run_extract
  fit_candidate
  "$GO" run ./cmd/secvec-plan-gen "$CANDIDATE_MODEL" >/dev/null
  log "validated $CANDIDATE_MODEL with secvec-plan-gen; running Go/Python float64 parity"
  SECVEC_STATE_GOLDEN="$GOLDEN_BIN" SECVEC_STATE_MODEL="$CANDIDATE_MODEL" \
    "$GO" test -tags minirehs_regions -count=1 -run TestStateClusterModelPythonFloat64Parity .
  log "train complete: $CANDIDATE_MODEL"
}

cmd_ablate() {
  run_compose
  run_extract
  fit_candidate --ablate
  "$PY" - "$OUT_DIR/ablations/ablation.json" <<'PY'
import json, sys
p = sys.argv[1]
doc = json.load(open(p))
def row(name, entry):
    val = entry.get("val_slices", {})
    cf = entry.get("cf_ood_slices", {})
    def r(slice_name, split):
        m = split.get(slice_name, {})
        return m
    v_all = r("all", val); v_ro = r("request_only", val); v_pure = r("pure_behavioral", val)
    v_ops = r("ops_and_twins_benign", val)
    c_all = r("all", cf)
    def f(x, k):
        v = x.get(k)
        return "-" if v is None else f"{v:.3f}" if isinstance(v, float) else str(v)
    return "| {} | {} | {} | {} | {} | {} | {} | {} | {} |".format(
        name,
        entry.get("bytes", "-"),
        f(v_all, "stage1_review_recall"),
        f(v_ro, "stage1_review_recall"),
        f(v_pure, "stage1_review_recall"),
        f(v_all, "stage2_top1_accuracy"),
        f(v_ops, "benign_block"),
        f(c_all, "benign_block"),
        f(c_all, "stage2_top1_accuracy"),
    )
print("| variant | bytes | val_all_rec | val_ro_rec | val_pure_rec | val_top1 | val_ops_block | cf_all_block | cf_top1 |")
print("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
print(row("baseline", doc["baseline"]))
for name in sorted(doc.get("variants", {})):
    print(row(name, doc["variants"][name]))
PY
}

cmd_xray() {
  local model="${1:-$CANDIDATE_MODEL}"
  local compare="${2:-}"
  if [[ -n "$compare" ]]; then
    "$GO" run -tags minirehs_regions ./cmd/secvec-cluster-train \
      -mode xray -model "$model" -compare-model "$compare"
  else
    "$GO" run -tags minirehs_regions ./cmd/secvec-cluster-train \
      -mode xray -model "$model"
  fi
}

cmd_triage() {
  local model="${1:-$CANDIDATE_MODEL}"
  local baseline="${2:-$BASELINE_MODEL}"
  mkdir -p "$OUT_DIR"
  local base_snap="$OUT_DIR/canary_baseline.json"
  local cand_snap="$OUT_DIR/canary_candidate.json"
  local triage_json="$OUT_DIR/triage.json"
  log "capturing baseline canary snapshot ($baseline)"
  "$GO" run -tags minirehs_regions ./cmd/secvec-cluster-train \
    -mode triage -model "$baseline" -datasets "$DATASETS_DIR" \
    -save-snapshot "$base_snap" >/dev/null
  log "running frozen canary triage (candidate=$model baseline=$baseline)"
  set +e
  "$GO" run -tags minirehs_regions ./cmd/secvec-cluster-train \
    -mode triage -model "$model" -compare-model "$baseline" \
    -datasets "$DATASETS_DIR" -save-snapshot "$cand_snap" \
    -diff-baseline "$base_snap" -fail-on-regression >"$triage_json"
  local code=$?
  set -e
  "$PY" - "$triage_json" "$base_snap" "$cand_snap" <<'PY'
import json, sys
triage = json.load(open(sys.argv[1]))
print(json.dumps({
    "model": triage.get("model"),
    "model_sha256": triage.get("model_sha256"),
    "diff": triage.get("diff"),
    "scorecard": triage.get("scorecard"),
    "compare": (triage.get("compare") or {}).get("scorecard"),
    "diff_vs_primary": (triage.get("compare") or {}).get("diff_vs_primary"),
    "baseline_snapshot": sys.argv[2],
    "candidate_snapshot": sys.argv[3],
}, indent=2))
PY
  return "$code"
}

cmd_promote() {
  [[ -f "$CANDIDATE_MODEL" ]] || { log "missing candidate model: $CANDIDATE_MODEL"; exit 1; }
  [[ -f "$RECEIPT_JSON" ]] || { log "missing receipt: $RECEIPT_JSON"; exit 1; }
  log "verifying deterministic receipt before promotion"
  "${PY_ML[@]}" cmd/secvec-cluster-train/fit.py "$DATA_DIR" "$CANDIDATE_MODEL" \
    --report "$REPORT_JSON" --golden "$GOLDEN_BIN" --verify-receipt "$RECEIPT_JSON"
  "$GO" run ./cmd/secvec-plan-gen "$CANDIDATE_MODEL" >/dev/null
  cp "$CANDIDATE_MODEL" "$BASELINE_MODEL"
  log "promoted $CANDIDATE_MODEL -> $BASELINE_MODEL"
  SECVEC_STATE_GOLDEN="$GOLDEN_BIN" SECVEC_STATE_MODEL="$BASELINE_MODEL" \
    "$GO" test -tags minirehs_regions -count=1 . ./cmd/secvec-cluster-train
  "$GO" test -tags minirehs_regions -count=1 -run 'ZeroAlloc' .
  "$GO" test -tags minirehs_regions -run '^$' -bench 'BenchmarkStateCluster' -benchmem -benchtime=1x .
  log "promotion verification complete"
}

usage() {
  cat >&2 <<EOF
Usage: $0 <command> [args]
  prepare                         ensure corpora + compose sessions
  train                           compose, extract, fit candidate + report/golden/receipt, validate + parity
  ablate                          fit candidate with --ablate and print subspace table
  xray [model.svhf] [baseline]    SVHCLU01 X-ray (optionally compare two models)
  triage [candidate] [baseline]   frozen canary triage snapshot comparison (-fail-on-regression)
  promote                         verify receipt, copy candidate to assets, run Go/parity/zero-alloc/bench matrix
EOF
}

case "${1:-}" in
  prepare) shift; cmd_prepare "$@" ;;
  train) shift; cmd_train "$@" ;;
  ablate) shift; cmd_ablate "$@" ;;
  xray) shift; cmd_xray "$@" ;;
  triage) shift; cmd_triage "$@" ;;
  promote) shift; cmd_promote "$@" ;;
  *) usage; exit 2 ;;
esac
