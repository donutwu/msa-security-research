#!/usr/bin/env bash
set -euo pipefail

SCENARIO="${1:-}"
TRACE_ID="${2:-}"

if [[ ! "$SCENARIO" =~ ^(E1|E2-1|E2-2|E2-3)$ ]]; then
  echo "Usage: $0 {E1|E2-1|E2-2|E2-3} <trace_id>"
  exit 1
fi

if [[ ! "$TRACE_ID" =~ ^[[:xdigit:]]{32}$ ]] ||
   [[ "$TRACE_ID" =~ ^0+$ ]]; then
  echo "ERROR: Invalid Trace ID"
  exit 1
fi

TRACE_ID="${TRACE_ID,,}"

# ==========================================
# Experiment Configuration
# ==========================================
NS="default"
TARGET="http://details:9080/details/0"
OUT="experiments/results/bookinfo/event-replay/${SCENARIO}"

REQUEST_STEPS=(20 40 60 80 100)
REQUEST_DELAY=0.5
COOLDOWN=120
POST_OBSERVE=90

command -v kubectl >/dev/null
command -v python3 >/dev/null

# ==========================================
# Prevent Overwriting
# ==========================================
if [[ -e "$OUT" ]]; then
  echo "ERROR: Experiment directory already exists: $OUT"
  exit 1
fi

# ==========================================
# Find Source Pod
# ==========================================
SOURCE_POD="$(
  kubectl get pods -n "$NS" \
    -l app=productpage \
    -o jsonpath='{.items[0].metadata.name}'
)"

if [[ -z "$SOURCE_POD" ]]; then
  echo "ERROR: productpage Pod not found"
  exit 1
fi

# ==========================================
# Find Analyzer Pods
# ==========================================
mapfile -t ANALYZER_PODS < <(
  kubectl get pods -n "$NS" \
    -l app=mso-security-analyzer \
    -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}'
)

if (( ${#ANALYZER_PODS[@]} == 0 )); then
  echo "ERROR: Analyzer Pod not found"
  exit 1
fi

mkdir -p "$OUT"

{
  echo "Scenario: $SCENARIO"
  echo "Target: $TARGET"
  echo "Source Pod: $SOURCE_POD"
  echo "Trace ID: $TRACE_ID"
  echo "Request steps: ${REQUEST_STEPS[*]}"
  echo "Request delay: $REQUEST_DELAY"
  echo "Cooldown: $COOLDOWN"
  echo "Post observation: $POST_OBSERVE"
  echo "Start UTC: $(date -u +%FT%TZ)"
} > "$OUT/experiment_info.txt"

echo "=================================="
echo "Bookinfo Event Replay $SCENARIO"
echo "Trace ID: $TRACE_ID"
echo "Requests: ${REQUEST_STEPS[*]}"
echo "=================================="

# ==========================================
# Execute Experiments
# ==========================================
for i in "${!REQUEST_STEPS[@]}"; do

  N="${REQUEST_STEPS[$i]}"
  DIR="$OUT/${N}requests"

  mkdir -p "$DIR"

  echo
  echo "===== ${SCENARIO}-${N} START ====="

  date -u +%FT%TZ | tee "$DIR/start.txt"

  set +e

  kubectl exec -i "$SOURCE_POD" \
    -n "$NS" -c productpage -- \
    python3 - "$TRACE_ID" "$TARGET" "$N" "$REQUEST_DELAY" <<'PY' 2>&1 | tee "$DIR/replay.txt"

import sys
import time
import urllib.request
import urllib.error

trace_id, url, count_raw, delay_raw = sys.argv[1:]

count = int(count_raw)
delay = float(delay_raw)

span_id = "1122334455667788"

headers = {
    "traceparent": f"00-{trace_id}-{span_id}-01",
    "b3": f"{trace_id}-{span_id}-1",
    "x-b3-traceid": trace_id,
    "x-b3-spanid": span_id,
    "x-b3-sampled": "1"
}

success = 0
failed = 0

for i in range(count):
    req = urllib.request.Request(
        url,
        headers=headers,
        method="GET"
    )

    try:
        with urllib.request.urlopen(req, timeout=5) as response:
            response.read()
            status = response.status

        print(
            f"{i+1}/{count}: HTTP {status}",
            flush=True
        )

        if 200 <= status < 300:
            success += 1
        else:
            failed += 1

    except urllib.error.HTTPError as e:
        failed += 1
        print(
            f"{i+1}/{count}: HTTP {e.code}",
            flush=True
        )

    except Exception as e:
        failed += 1
        print(
            f"{i+1}/{count}: ERROR {e}",
            flush=True
        )

    if i < count - 1:
        time.sleep(delay)

print(
    f"SUMMARY total={count} "
    f"success={success} "
    f"failed={failed}",
    flush=True
)

if failed:
    sys.exit(2)
PY

  ATTACK_RC=${PIPESTATUS[0]}
  set -e

  date -u +%FT%TZ | tee "$DIR/end.txt"
  echo "$ATTACK_RC" > "$DIR/attack_exit_code.txt"

  if (( ATTACK_RC != 0 )); then
    echo "WARNING: Replay requests had failures"
  fi

  # Wait for delayed OTel Span Metrics
  echo "Waiting ${POST_OBSERVE}s for metrics..."
  sleep "$POST_OBSERVE"

  date -u +%FT%TZ | tee "$DIR/log_capture_time.txt"

  # ==========================================
  # Save MSO Analyzer Logs
  # ==========================================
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

    grep -E \
      '\[EventReplay-[ABC]\] default/details ' \
      "$DIR/${POD}.log" \
      > "$DIR/${POD}.event_replay.log" || true

  done

  echo "===== ${SCENARIO}-${N} END ====="

  if (( i < ${#REQUEST_STEPS[@]} - 1 )); then
    echo "Cooling down for ${COOLDOWN}s..."
    sleep "$COOLDOWN"
  fi

done

echo "End UTC: $(date -u +%FT%TZ)" \
  >> "$OUT/experiment_info.txt"

echo
echo "Bookinfo Event Replay ${SCENARIO} completed."
