#!/usr/bin/env bash
set -euo pipefail

SCENARIO="${1:-}"

case "$SCENARIO" in
  E1|E2-1|E2-2|E2-3) ;;
  *)
    echo "Usage: $0 {E1|E2-1|E2-2|E2-3}"
    exit 1
    ;;
esac

TARGET="http://192.168.49.2:31696/productpage"
OUT="experiments/results/bookinfo/ddos/${SCENARIO}"

DURATION="120s"
CONNECTIONS=100
COOLDOWN=120
RPS_STEPS=(50 100 200 300 500)

NS="default"
HPA="e2-3-productpage-hpa"
DEPLOY="productpage-v1"

mkdir -p "$OUT"

# Check existing experiment files before running
for RPS in "${RPS_STEPS[@]}"; do
  DIR="$OUT/${RPS}rps"

  if [[ -e "$DIR/start.txt" || -e "$DIR/fortio.txt" ||
        -e "$DIR/hpa.csv" ]]; then
    echo "ERROR: Existing experiment data found: $DIR"
    exit 1
  fi
done

command -v fortio >/dev/null
command -v kubectl >/dev/null
command -v python3 >/dev/null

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

# E2-3 requires an active HPA
if [[ "$SCENARIO" == "E2-3" ]]; then
  kubectl get hpa "$HPA" -n "$NS" >/dev/null

  HPA_ACTIVE="$(
    kubectl get hpa "$HPA" -n "$NS" -o json |
    python3 -c '
import json, sys
hpa = json.load(sys.stdin)
conditions = hpa.get("status", {}).get("conditions", [])
print(any(
    c.get("type") == "ScalingActive"
    and c.get("status") == "True"
    for c in conditions
))
'
  )"

  if [[ "$HPA_ACTIVE" != "True" ]]; then
    echo "ERROR: E2-3 HPA ScalingActive is not True."
    exit 1
  fi
fi

# Write experiment metadata
{
  echo "Scenario: $SCENARIO"
  echo "Target: $TARGET"
  echo "Duration: $DURATION"
  echo "Connections: $CONNECTIONS"
  echo "Cooldown: $COOLDOWN"
  echo "RPS: ${RPS_STEPS[*]}"
  echo "Start UTC: $(date -u +%FT%TZ)"
} > "$OUT/experiment_info.txt"

echo "=================================="
echo "Bookinfo DDoS ${SCENARIO}"
echo "RPS: ${RPS_STEPS[*]}"
echo "Duration: $DURATION"
echo "Cooldown: ${COOLDOWN}s"
echo "=================================="

# Record one HPA sample
record_hpa_sample() {
  local output="$1"
  local phase="$2"
  local timestamp hpa_json deploy_json

  timestamp="$(date -u +%FT%TZ)"

  hpa_json="$(kubectl get hpa "$HPA" -n "$NS" -o json)" || return 1
  deploy_json="$(kubectl get deployment "$DEPLOY" -n "$NS" -o json)" || return 1

  python3 - "$timestamp" "$phase" "$output" \
    "$hpa_json" "$deploy_json" <<'PY'
import csv
import json
import sys

timestamp, phase, output, hpa_raw, deploy_raw = sys.argv[1:]

hpa = json.loads(hpa_raw)
deploy = json.loads(deploy_raw)

status = hpa.get("status", {})
deploy_status = deploy.get("status", {})

cpu = ""

for metric in status.get("currentMetrics", []):
    if metric.get("type") == "ContainerResource":
        resource = metric.get("containerResource", {})
        if (
            resource.get("name") == "cpu"
            and resource.get("container") == "productpage"
        ):
            cpu = resource.get("current", {}).get(
                "averageUtilization", ""
            )

row = [
    timestamp,
    phase,
    cpu,
    status.get("currentReplicas", ""),
    status.get("desiredReplicas", ""),
    deploy_status.get("readyReplicas", 0),
]

with open(output, "a", newline="", encoding="utf-8") as f:
    csv.writer(f).writerow(row)
PY
}

# Monitor HPA in the background during Fortio
monitor_hpa() {
  local output="$1"

  while true; do
    record_hpa_sample "$output" "during" || {
      echo "WARNING: Failed to record HPA sample." >&2
    }
    sleep 5
  done
}

HPA_MONITOR_PID=""

stop_hpa_monitor() {
  if [[ -n "$HPA_MONITOR_PID" ]]; then
    kill "$HPA_MONITOR_PID" 2>/dev/null || true
    wait "$HPA_MONITOR_PID" 2>/dev/null || true
    HPA_MONITOR_PID=""
  fi
}

trap stop_hpa_monitor EXIT

for i in "${!RPS_STEPS[@]}"; do

  RPS="${RPS_STEPS[$i]}"
  DIR="$OUT/${RPS}rps"

  mkdir -p "$DIR"

  echo
  echo "===== ${SCENARIO}-${RPS} START ====="

  if [[ "$SCENARIO" == "E2-3" ]]; then
    HPA_FILE="$DIR/hpa.csv"

    echo \
      "timestamp_utc,phase,cpu_utilization,current_replicas,desired_replicas,ready_replicas" \
      > "$HPA_FILE"

    # Record state immediately before the attack
    record_hpa_sample "$HPA_FILE" "before"

    echo "Starting HPA monitor..."
    monitor_hpa "$HPA_FILE" &
    HPA_MONITOR_PID="$!"
  fi

  date -u +%FT%TZ | tee "$DIR/start.txt"

  fortio load \
    -qps "$RPS" \
    -c "$CONNECTIONS" \
    -t "$DURATION" \
    "$TARGET" \
    2>&1 | tee "$DIR/fortio.txt"

  date -u +%FT%TZ | tee "$DIR/end.txt"

  if [[ "$SCENARIO" == "E2-3" ]]; then
    stop_hpa_monitor
    record_hpa_sample "$HPA_FILE" "after"
  fi

  echo "Saving MSO Logs..."

  for POD in "${ANALYZER_PODS[@]}"; do
    kubectl logs "$POD" \
      -n "$NS" \
      -c analyzer \
      --timestamps \
      --tail=-1 \
      > "$DIR/${POD}.log" \
      2> "$DIR/${POD}.stderr" || {
        echo "WARNING: Failed to save logs from $POD"
      }
  done

  echo "===== ${SCENARIO}-${RPS} END ====="

  grep -E \
    'Code 200|Code 429|Code 500|Code 503|All done' \
    "$DIR/fortio.txt" || true

  if (( i < ${#RPS_STEPS[@]} - 1 )); then
    echo "Cooling down for ${COOLDOWN}s..."
    sleep "$COOLDOWN"
  fi

done

echo
echo "Bookinfo ${SCENARIO} completed."
