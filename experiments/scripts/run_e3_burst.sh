#!/usr/bin/env bash
set -euo pipefail

NS="default"
DEPLOY="productpage-v1"
TARGET="http://192.168.49.2:31696/productpage"

OUT="experiments/results/bookinfo/ddos/E3"
DURATION="60s"
CONNECTIONS=100

PHASES=("P1-normal" "P2-attack" "P3-recovery")
RPS_STEPS=(50 300 50)

command -v fortio >/dev/null
command -v kubectl >/dev/null
command -v python3 >/dev/null

# E3 must run without E2-3 HPA
if kubectl get hpa e2-3-productpage-hpa \
    -n "$NS" >/dev/null 2>&1; then
  echo "ERROR: E2-3 HPA is still enabled."
  exit 1
fi

# Check productpage resource configuration
RESOURCES="$(
  kubectl get deployment "$DEPLOY" -n "$NS" \
    -o jsonpath='{.spec.template.spec.containers[?(@.name=="productpage")].resources}'
)"

if [[ -n "$RESOURCES" && "$RESOURCES" != "{}" ]]; then
  echo "ERROR: Productpage resources are not restored."
  echo "$RESOURCES"
  exit 1
fi

# Check replica count
REPLICAS="$(
  kubectl get deployment "$DEPLOY" -n "$NS" \
    -o jsonpath='{.spec.replicas}'
)"

if [[ "$REPLICAS" != "1" ]]; then
  echo "ERROR: Expected 1 replica, got $REPLICAS"
  exit 1
fi

kubectl rollout status deployment/"$DEPLOY" \
  -n "$NS" --timeout=180s

# Find MSO Analyzer Pods
mapfile -t ANALYZER_PODS < <(
  kubectl get pods -n "$NS" \
    -l app=mso-security-analyzer \
    -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}'
)

if (( ${#ANALYZER_PODS[@]} == 0 )); then
  echo "ERROR: No MSO Analyzer Pod found."
  exit 1
fi

mkdir -p "$OUT"

{
  echo "Scenario: E3 Burst DDoS"
  echo "Target: $TARGET"
  echo "Duration per phase: $DURATION"
  echo "Connections: $CONNECTIONS"
  echo "Traffic pattern: 50 -> 300 -> 50 RPS"
  echo "Defense: None"
  echo "Start UTC: $(date -u +%FT%TZ)"
} > "$OUT/experiment_info.txt"

echo "phase,target_rps,start_utc,end_utc" \
  > "$OUT/phases.csv"

save_mso_logs() {
  local dir="$1"

  for pod in "${ANALYZER_PODS[@]}"; do
    kubectl logs "$pod" \
      -n "$NS" \
      -c analyzer \
      --timestamps \
      --tail=-1 \
      > "$dir/${pod}.log" \
      2> "$dir/${pod}.stderr" || {
        echo "WARNING: Failed to save logs from $pod"
      }
  done
}

# Save logs even if Fortio fails or experiment is interrupted
CURRENT_DIR=""
save_on_exit() {
  if [[ -n "$CURRENT_DIR" ]]; then
    echo "Saving final MSO logs..."
    save_mso_logs "$CURRENT_DIR" || true
  fi
}
trap save_on_exit EXIT

date -u +%FT%TZ | tee "$OUT/start.txt"

for i in "${!PHASES[@]}"; do
  PHASE="${PHASES[$i]}"
  RPS="${RPS_STEPS[$i]}"
  DIR="$OUT/$PHASE"

  mkdir -p "$DIR"
  CURRENT_DIR="$DIR"

  echo
  echo "================================"
  echo "E3 $PHASE : $RPS RPS"
  echo "================================"

  START="$(date -u +%FT%TZ)"
  echo "$START" | tee "$DIR/start.txt"

  fortio load \
    -qps "$RPS" \
    -c "$CONNECTIONS" \
    -t "$DURATION" \
    "$TARGET" \
    2>&1 | tee "$DIR/fortio.txt"

  END="$(date -u +%FT%TZ)"
  echo "$END" | tee "$DIR/end.txt"

  echo "$PHASE,$RPS,$START,$END" \
    >> "$OUT/phases.csv"

  echo "Saving MSO logs..."
  save_mso_logs "$DIR"

  grep -E \
    'Code 200|Code 429|Code 500|Code 503|All done' \
    "$DIR/fortio.txt" || true

done

date -u +%FT%TZ | tee "$OUT/end.txt"

CURRENT_DIR=""

echo
echo "E3 burst experiment completed."
echo "Results: $OUT"
