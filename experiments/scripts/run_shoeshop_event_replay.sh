#!/usr/bin/env bash
set -euo pipefail

SCENARIO="${1:-}"
TRACE_ID="${2:-}"

case "$SCENARIO" in
  E1|E2-1|E2-2|E2-3) ;;
  *)
    echo "Usage: $0 {E1|E2-1|E2-2|E2-3} TRACE_ID"
    exit 1
    ;;
esac

if [[ ! "$TRACE_ID" =~ ^[0-9a-fA-F]{32}$ ]] ||
   [[ "$TRACE_ID" =~ ^0{32}$ ]]; then
  echo "ERROR: Supply an existing 32-character Trace ID."
  exit 1
fi

NS="default"
TARGET="http://order-service:8081/api/order"
OUT="experiments/results/shoe-shop/eventreplay/${SCENARIO}"

# Same structure as run_ddos.sh
REQUEST_STEPS=(20 40 60 80 100)
INTERVAL=0.2
COOLDOWN=150
MONITOR_INTERVAL=5



mkdir -p "$OUT"

# Check existing experiment files before running
for COUNT in "${REQUEST_STEPS[@]}"; do
  DIR="$OUT/${COUNT}requests"

  if [[ -e "$DIR/start.txt" ||
        -e "$DIR/requests.csv" ||
        -e "$DIR/end.txt" ]]; then
    echo "ERROR: Existing experiment data found: $DIR"
    exit 1
  fi
done

command -v kubectl >/dev/null
command -v python3 >/dev/null

# Find productpage Pod
PRODUCTPAGE_POD="$(
  kubectl get pods -n "$NS" \
    -l app=productpage \
    -o jsonpath='{.items[0].metadata.name}'
)"

if [[ -z "$PRODUCTPAGE_POD" ]]; then
  echo "ERROR: No productpage Pod found."
  exit 1
fi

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

# Check Python availability inside productpage
kubectl exec -n "$NS" "$PRODUCTPAGE_POD" \
  -c productpage -- python3 --version >/dev/null

# Write experiment metadata
{
  echo "Scenario: $SCENARIO"
  echo "Target: $TARGET"
  echo "Source Pod: $PRODUCTPAGE_POD"
  echo "Trace ID: $TRACE_ID"
  echo "Requests: ${REQUEST_STEPS[*]}"
  echo "Interval: $INTERVAL"
  echo "Cooldown: $COOLDOWN"
  echo "Start UTC: $(date -u +%FT%TZ)"
} > "$OUT/experiment_info.txt"

echo "=================================="
echo "Shoe-Shop Event Replay ${SCENARIO}"
echo "Requests: ${REQUEST_STEPS[*]}"
echo "Trace ID: $TRACE_ID"
echo "Interval: ${INTERVAL}s"
echo "Cooldown: ${COOLDOWN}s"
echo "=================================="

# Monitor MSO Analyzer Logs during each stage
monitor_mso() {
  local dir="$1"

  for pod in "${ANALYZER_PODS[@]}"; do
    (
      while true; do
        echo "===== $(date -u +%FT%TZ) ====="

        kubectl logs "$pod" \
          -n "$NS" \
          -c analyzer \
          --since=10s \
          --timestamps 2>&1 |
          grep -E \
            'EventReplay|Event Replay|order-service|Final Risk|Anomaly score|Bottleneck score' \
          || true

        sleep "$MONITOR_INTERVAL"
      done
    ) > "$dir/${pod}_timeline.log" &
    MONITOR_PIDS+=("$!")
  done
}

MONITOR_PIDS=()

stop_mso_monitor() {
  for pid in "${MONITOR_PIDS[@]}"; do
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  MONITOR_PIDS=()
}

trap stop_mso_monitor EXIT

# Execute replay requests inside productpage Pod
run_replay() {
  local count="$1"
  local operation_id="$2"
  local order_details="$3"
  local output="$4"

  kubectl exec -i -n "$NS" "$PRODUCTPAGE_POD" \
    -c productpage -- \
    python3 - "$count" "$TRACE_ID" \
    "$INTERVAL" "$operation_id" \
    "$order_details" "$TARGET" "$SCENARIO" \
    > "$output" <<'PY'
import csv
import json
import sys
import time
import urllib.request
import urllib.error
from datetime import datetime, timezone

count = int(sys.argv[1])
trace_id = sys.argv[2].lower()
interval = float(sys.argv[3])
operation_id = sys.argv[4]
order_details = sys.argv[5]
target = sys.argv[6]
scenario = sys.argv[7]

span_id = "1122334455667788"

headers = {
    "Content-Type": "application/json",
    "X-Operation-ID": operation_id,

    # W3C Trace Context
    "traceparent": f"00-{trace_id}-{span_id}-01",

    # B3 Trace Context
    "b3": f"{trace_id}-{span_id}-1",
    "x-b3-traceid": trace_id,
    "x-b3-spanid": span_id,
    "x-b3-sampled": "1",
}

# E2-3: Replay an expired request (TTL = 60s).
if scenario == "E2-3":
    headers["x-mso-request-timestamp"] = str(
        int(time.time()) - 120
    )

# Fixed POST body within one experiment stage
body = json.dumps({
    "customerId": 1,
    "orderDetails": order_details
}).encode("utf-8")

writer = csv.writer(sys.stdout)
writer.writerow([
    "timestamp_utc",
    "request_no",
    "trace_id",
    "operation_id",
    "http_status",
    "latency_ms",
    "response"
])

for i in range(1, count + 1):
    timestamp = datetime.now(timezone.utc).isoformat()
    start = time.perf_counter()

    status = 0
    response = ""

    request = urllib.request.Request(
        target,
        data=body,
        headers=headers,
        method="POST"
    )

    try:
        with urllib.request.urlopen(
            request, timeout=10
        ) as result:
            status = result.status
            response = result.read().decode(
                "utf-8", errors="replace"
            )

    except urllib.error.HTTPError as e:
        status = e.code
        response = e.read().decode(
            "utf-8", errors="replace"
        )

    except Exception as e:
        response = str(e)

    latency = (
        time.perf_counter() - start
    ) * 1000

    writer.writerow([
        timestamp,
        i,
        trace_id,
        operation_id,
        status,
        round(latency, 2),
        response
    ])
    sys.stdout.flush()

    if i < count:
        time.sleep(interval)
PY
}

# Summarize request results
summarize_requests() {
  local input="$1"
  local output="$2"

  python3 - "$input" "$output" <<'PY'
import csv
import json
import sys
from collections import Counter

input_file, output_file = sys.argv[1:]

with open(input_file, newline="") as f:
    rows = list(csv.DictReader(f))

statuses = Counter(
    row["http_status"] for row in rows
)

summary = {
    "total_requests": len(rows),
    "http_status_counts": dict(statuses),
    "successful_2xx": sum(
        200 <= int(row["http_status"]) < 300
        for row in rows
    ),
    "rejected_or_failed": sum(
        not (200 <= int(row["http_status"]) < 300)
        for row in rows
    )
}

with open(output_file, "w") as f:
    json.dump(summary, f, indent=2)

print(json.dumps(summary, indent=2))
PY
}

# Main experiment loop
for i in "${!REQUEST_STEPS[@]}"; do

  COUNT="${REQUEST_STEPS[$i]}"
  DIR="$OUT/${COUNT}requests"

  mkdir -p "$DIR"

  echo
  echo "===== ${SCENARIO}-${COUNT} START ====="

  # Prevent stages from overlapping without operator confirmation
  echo "Confirm MSO A=0 and B has returned to baseline."
  CONFIRM="y"  # Auto-continue without prompting

  if [[ "$CONFIRM" != "y" && "$CONFIRM" != "Y" ]]; then
    echo "Experiment stopped."
    exit 1
  fi

  OPERATION_ID="mso-${SCENARIO}-${COUNT}-$(date -u +%s)"
  ORDER_DETAILS="MSO ${SCENARIO} ${COUNT} Replay Test"

  {
    echo "Count: $COUNT"
    echo "Trace ID: $TRACE_ID"
    echo "Operation ID: $OPERATION_ID"
    echo "Order Details: $ORDER_DETAILS"
  } > "$DIR/request_info.txt"

  # Record attack start
  date -u +%FT%TZ | tee "$DIR/start.txt"

  echo "Starting MSO monitor..."
  monitor_mso "$DIR"

  echo "Sending ${COUNT} replay requests..."

  run_replay \
    "$COUNT" \
    "$OPERATION_ID" \
    "$ORDER_DETAILS" \
    "$DIR/requests.csv"

  date -u +%FT%TZ | tee "$DIR/end.txt"

  echo "Summarizing requests..."
  summarize_requests \
    "$DIR/requests.csv" \
    "$DIR/summary.json"

  # Continue monitoring for delayed Event Replay risk.
  POST_OBSERVE_SECONDS=120

  echo "Monitoring post-attack risk for ${POST_OBSERVE_SECONDS} seconds..."
  sleep "$POST_OBSERVE_SECONDS"

  echo "Saving MSO Logs after observation..."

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

  stop_mso_monitor

  echo "===== ${SCENARIO}-${COUNT} END ====="

  if (( i < ${#REQUEST_STEPS[@]} - 1 )); then
    echo "Cooling down for ${COOLDOWN}s..."
    REMAINING_COOLDOWN=$((COOLDOWN - POST_OBSERVE_SECONDS))

    if (( REMAINING_COOLDOWN > 0 )); then
      sleep "$REMAINING_COOLDOWN"
    fi

    echo "Cooldown finished."
    echo "Verify MSO A=0 and B baseline before next stage."
  fi

done

echo
echo "Shoe-Shop ${SCENARIO} completed."
echo "Results: $OUT"
echo "Restart order-service only after saving all results."
