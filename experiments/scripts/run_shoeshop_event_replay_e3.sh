#!/usr/bin/env bash
set -euo pipefail

NS="default"
TRACE_ID="${1:-}"
TARGET="http://order-service:8081/api/order"

OUT="experiments/results/shoe-shop/eventreplay/E3"

STAGE_REQUESTS=(40 120 40)
STAGE_INTERVALS=(3 1 3)
STAGE_NAMES=(LOW HIGH LOW)

POST_OBSERVE=120

if [[ ! "$TRACE_ID" =~ ^[[:xdigit:]]{32}$ ]] ||
   [[ "$TRACE_ID" =~ ^0+$ ]]; then
  echo "Usage: $0 EXISTING_32_CHAR_TRACE_ID"
  exit 1
fi

TRACE_ID="${TRACE_ID,,}"

command -v kubectl >/dev/null
command -v python3 >/dev/null

echo "Checking E2 defenses..."

kubectl get deployment order-service -n "$NS" -o json |
python3 -c '
import json, sys

d = json.load(sys.stdin)

keys = [
    "security.mso.research/idempotency",
    "security.mso.research/replay-id-protection",
    "security.mso.research/request-ttl"
]

for obj in [
    d["metadata"],
    d["spec"]["template"]["metadata"]
]:
    annotations = obj.get("annotations", {})

    for key in keys:
        if key in annotations:
            sys.exit(
                "ERROR: E2 annotation remains: " + key
            )

print("OK: No known E2 annotations remain.")
'

for filter in \
  order-replay-protection \
  order-replay-ttl-protection; do

  if kubectl get envoyfilter "$filter" \
      -n "$NS" >/dev/null 2>&1; then
    echo "ERROR: E2 EnvoyFilter remains: $filter"
    exit 1
  fi
done

SOURCE_POD="$(
  kubectl get pods -n "$NS" \
    -l app=productpage \
    -o jsonpath='{.items[0].metadata.name}'
)"

if [[ -z "$SOURCE_POD" ]]; then
  echo "ERROR: productpage Pod not found"
  exit 1
fi

mapfile -t ANALYZER_PODS < <(
  kubectl get pods -n "$NS" \
    -l app=mso-security-analyzer \
    -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}'
)

if (( ${#ANALYZER_PODS[@]} == 0 )); then
  echo "ERROR: Analyzer Pod not found"
  exit 1
fi

# Overwrite previous E3 results.
if [[ "$OUT" != "experiments/results/shoe-shop/eventreplay/E3" ]]; then
  echo "ERROR: Unexpected output directory"
  exit 1
fi

rm -rf -- "$OUT"
mkdir -p "$OUT"

START_UTC="$(date -u +%FT%TZ)"

# Keep the same operation and body throughout E3.
OPERATION_ID="E3-$(date -u +%Y%m%d%H%M%S)"
ORDER_DETAILS="MSO-ShoeShop-E3-Replay"

cat > "$OUT/experiment_info.txt" <<INFO
Scenario: E3
Description: Low -> High -> Low Event Replay
Target: $TARGET
Source Pod: $SOURCE_POD
Trace ID: $TRACE_ID
Operation ID: $OPERATION_ID
Order Details: $ORDER_DETAILS
Stage 1: 40 requests, interval 3 seconds
Stage 2: 120 requests, interval 1 second
Stage 3: 40 requests, interval 3 seconds
Post observation: ${POST_OBSERVE}s
C: 1.00 assumed, not verified
Start UTC: $START_UTC
INFO

echo \
"stage,intensity,requests,interval_seconds,start_utc,end_utc,exit_code" \
> "$OUT/stage_timeline.csv"

echo \
"stage,intensity,request_no,timestamp_utc,http_status,latency_ms,response" \
> "$OUT/requests.csv"

echo
echo "======================================"
echo "Shoe-Shop Event Replay E3"
echo "Trace ID: $TRACE_ID"
echo "Stages: 40 -> 120 -> 40"
echo "Intervals: 3s -> 1s -> 3s"
echo "Post Observation: ${POST_OBSERVE}s"
echo "======================================"

for i in "${!STAGE_REQUESTS[@]}"; do

  STAGE=$((i+1))
  N="${STAGE_REQUESTS[$i]}"
  INTERVAL="${STAGE_INTERVALS[$i]}"
  INTENSITY="${STAGE_NAMES[$i]}"

  DIR="$OUT/stage${STAGE}_${N}requests"
  mkdir -p "$DIR"

  STAGE_START="$(date -u +%FT%TZ)"

  echo
  echo "Stage $STAGE: $INTENSITY"
  echo "Requests: $N"
  echo "Interval: ${INTERVAL}s"

  set +e

  kubectl exec -i "$SOURCE_POD" \
    -n "$NS" -c productpage -- \
    python3 - \
    "$TRACE_ID" "$TARGET" "$N" "$INTERVAL" \
    "$OPERATION_ID" "$ORDER_DETAILS" \
    "$STAGE" "$INTENSITY" \
    > "$DIR/requests.csv" \
    2> "$DIR/requests.stderr" <<'PY'
import csv
import json
import sys
import time
import datetime
import urllib.request
import urllib.error

(
    trace_id, url, n, interval,
    operation_id, order_details,
    stage, intensity
) = sys.argv[1:]

n = int(n)
interval = float(interval)

span_id = "1122334455667788"

headers = {
    "Content-Type": "application/json",
    "X-Operation-ID": operation_id,
    "traceparent": f"00-{trace_id}-{span_id}-01",
    "b3": f"{trace_id}-{span_id}-1",
    "x-b3-traceid": trace_id,
    "x-b3-spanid": span_id,
    "x-b3-sampled": "1"
}

body = json.dumps({
    "customerId": 1,
    "orderDetails": order_details
}).encode("utf-8")

writer = csv.writer(sys.stdout)

writer.writerow([
    "stage",
    "intensity",
    "request_no",
    "timestamp_utc",
    "http_status",
    "latency_ms",
    "response"
])

success = 0
failed = 0
start = time.monotonic()

for i in range(n):
    scheduled = start + i * interval
    remaining = scheduled - time.monotonic()

    if remaining > 0:
        time.sleep(remaining)

    now = datetime.datetime.now(
        datetime.timezone.utc
    ).isoformat(timespec="milliseconds")

    begin = time.perf_counter()

    status = 0
    response = ""

    req = urllib.request.Request(
        url,
        data=body,
        headers=headers,
        method="POST"
    )

    try:
        with urllib.request.urlopen(
            req, timeout=10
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
        time.perf_counter() - begin
    ) * 1000

    if 200 <= status < 300:
        success += 1
    else:
        failed += 1

    writer.writerow([
        stage,
        intensity,
        i + 1,
        now,
        status,
        round(latency, 3),
        response
    ])

    sys.stdout.flush()

# Keep each stage at least N * interval seconds.
remaining = start + n * interval - time.monotonic()

if remaining > 0:
    time.sleep(remaining)

print(
    f"SUMMARY total={n} success={success} failed={failed}",
    file=sys.stderr,
    flush=True
)
PY

  RC=$?
  set -e

  STAGE_END="$(date -u +%FT%TZ)"

  echo \
"${STAGE},${INTENSITY},${N},${INTERVAL},${STAGE_START},${STAGE_END},${RC}" \
  >> "$OUT/stage_timeline.csv"

  # Append stage data, excluding the repeated CSV header.
  if [[ -f "$DIR/requests.csv" ]]; then
    tail -n +2 "$DIR/requests.csv" \
      >> "$OUT/requests.csv"
  fi

  echo "Stage $STAGE completed (exit=$RC)"

  if (( RC != 0 )); then
    echo "WARNING: Stage $STAGE returned errors"
  fi
done

date -u +%FT%TZ > "$OUT/attack_end.txt"

echo
echo "Attack completed."
echo "Observing MSO for ${POST_OBSERVE}s..."

sleep "$POST_OBSERVE"

echo "Saving Analyzer logs..."

for POD in "${ANALYZER_PODS[@]}"; do

  kubectl logs "$POD" \
    -n "$NS" \
    -c analyzer \
    --timestamps --tail=-1 \
    > "$OUT/${POD}.log" \
    2> "$OUT/${POD}.stderr" || true

  grep -E \
    '\[EventReplay-[ABC]\] default/(order-service|order) ' \
    "$OUT/${POD}.log" \
    > "$OUT/${POD}.event_replay.log" || true

done

echo "End UTC: $(date -u +%FT%TZ)" \
  >> "$OUT/experiment_info.txt"

echo
echo "======================================"
echo "E3 Completed"
echo "Results: $OUT"
echo "======================================"
