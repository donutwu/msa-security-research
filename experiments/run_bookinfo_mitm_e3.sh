#!/usr/bin/env bash
set -euo pipefail

NS="default"

SOURCE_CONTAINER="${SOURCE_CONTAINER:-mitm-curl-client}"
HTTP_TARGET="${HTTP_TARGET:-http://productpage:9080/productpage}"
TIMEOUT="${TIMEOUT:-10}"

OUT="experiments/results/bookinfo/mitm/E3"

STAGE_REQUESTS=(5 20 5)
STAGE_INTERVALS=(12 3 12)
STAGE_NAMES=(LOW HIGH LOW)

STAGE_DURATION=60
POST_OBSERVE=120

echo "===== Bookinfo MitM E3 ====="

# ------------------------------------------
# Verify E2 defenses are disabled
# ------------------------------------------

TLS_ANNOTATION="$(
  kubectl get deployment productpage-v1 -n "$NS" \
    -o jsonpath='{.metadata.annotations.security\.mso\.research/tls}'
)"

MTLS_ANNOTATION="$(
  kubectl get deployment productpage-v1 -n "$NS" \
    -o jsonpath='{.metadata.annotations.security\.mso\.research/mtls}'
)"

if [[ -n "$TLS_ANNOTATION" || -n "$MTLS_ANNOTATION" ]]; then
  echo "ERROR: E2 annotation remains."
  exit 1
fi

CONTAINERS="$(
  kubectl get deployment productpage-v1 -n "$NS" \
    -o jsonpath='{.spec.template.spec.containers[*].name}'
)"

if [[ " $CONTAINERS " == *" mso-tls-proxy "* ]]; then
  echo "ERROR: E2-1 TLS Proxy remains."
  exit 1
fi

# ------------------------------------------
# Source Pod
# ------------------------------------------

SOURCE_POD="$(
  kubectl get pods -n "$NS" \
    -l app=details \
    -o jsonpath='{.items[0].metadata.name}'
)"

if [[ -z "$SOURCE_POD" ]]; then
  echo "ERROR: details Pod not found."
  exit 1
fi

kubectl exec -n "$NS" "$SOURCE_POD" \
  -c "$SOURCE_CONTAINER" -- \
  curl --version >/dev/null

# ------------------------------------------
# Analyzer Pods
# ------------------------------------------

mapfile -t ANALYZER_PODS < <(
  kubectl get pods -n "$NS" \
    -l app=mso-security-analyzer \
    -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}'
)

if (( ${#ANALYZER_PODS[@]} == 0 )); then
  echo "ERROR: Analyzer Pod not found."
  exit 1
fi

# ------------------------------------------
# Output
# ------------------------------------------

if [[ "$OUT" != "experiments/results/bookinfo/mitm/E3" ]]; then
  echo "ERROR: Unexpected output directory."
  exit 1
fi

rm -rf -- "$OUT"
mkdir -p "$OUT"

START_UTC="$(date -u +%FT%TZ)"

cat > "$OUT/experiment_info.txt" <<INFO
Scenario: Bookinfo MitM E3
Description: Low -> High -> Low
Source Pod: $SOURCE_POD
Source Container: $SOURCE_CONTAINER
Target: $HTTP_TARGET
Stage 1: 5 requests / 60 seconds
Stage 2: 20 requests / 60 seconds
Stage 3: 5 requests / 60 seconds
Post Observation: ${POST_OBSERVE}s
C: Expected 1.00; verify from Analyzer
Start UTC: $START_UTC
INFO

echo \
"stage,intensity,requests,interval_seconds,start_utc,end_utc,exit_code" \
> "$OUT/stage_timeline.csv"

echo
echo "Source: $SOURCE_POD"
echo "Target: $HTTP_TARGET"
echo "Stages: 5 -> 20 -> 5"
echo "Intervals: 12s -> 3s -> 12s"
echo

# ------------------------------------------
# Execute three stages
# ------------------------------------------

for i in "${!STAGE_REQUESTS[@]}"; do

  STAGE=$((i+1))
  COUNT="${STAGE_REQUESTS[$i]}"
  INTERVAL="${STAGE_INTERVALS[$i]}"
  INTENSITY="${STAGE_NAMES[$i]}"

  DIR="$OUT/stage${STAGE}_${COUNT}requests"
  mkdir -p "$DIR"

  STAGE_START="$(date -u +%FT%TZ)"
  echo "$STAGE_START" > "$DIR/start.txt"

  echo
  echo "======================================"
  echo "Stage $STAGE: $INTENSITY"
  echo "Requests: $COUNT"
  echo "Interval: ${INTERVAL}s"
  echo "======================================"

  echo \
"timestamp_utc,request_no,http_code,time_total_s,exit_code" \
  > "$DIR/requests.csv"

  # Monotonic clock for scheduled requests
  STAGE_START_MONO="$(
    python3 -c 'import time; print(time.monotonic())'
  )"

  FAILED=0

  for (( j=1; j<=COUNT; j++ )); do

    OFFSET=$(( (j-1)*INTERVAL ))

    python3 - "$STAGE_START_MONO" "$OFFSET" <<'PY'
import sys
import time

start = float(sys.argv[1])
offset = float(sys.argv[2])

remaining = start + offset - time.monotonic()

if remaining > 0:
    time.sleep(remaining)
PY

    TIMESTAMP="$(date -u +%FT%TZ)"

    set +e

    RESULT="$(
      kubectl exec -n "$NS" "$SOURCE_POD" \
        -c "$SOURCE_CONTAINER" -- \
        curl -sS \
          --max-time "$TIMEOUT" \
          -o /dev/null \
          -w '%{http_code},%{time_total}' \
          "$HTTP_TARGET"
    )"

    EXIT_CODE=$?

    set -e

    IFS=',' read -r HTTP_CODE LATENCY <<< "$RESULT"

    HTTP_CODE="${HTTP_CODE:-000}"
    LATENCY="${LATENCY:-0}"

    echo \
"${TIMESTAMP},${j},${HTTP_CODE},${LATENCY},${EXIT_CODE}" \
    >> "$DIR/requests.csv"

    echo \
"Request ${j}/${COUNT}: HTTP=${HTTP_CODE}, exit=${EXIT_CODE}"

    if (( EXIT_CODE != 0 )) ||
       [[ ! "$HTTP_CODE" =~ ^2[0-9][0-9]$ ]]; then
      FAILED=$((FAILED+1))
    fi

  done

  # Wait until the 60-second stage boundary.
  python3 - "$STAGE_START_MONO" "$STAGE_DURATION" <<'PY'
import sys
import time

start = float(sys.argv[1])
duration = float(sys.argv[2])

remaining = start + duration - time.monotonic()

if remaining > 0:
    time.sleep(remaining)
PY

  STAGE_END="$(date -u +%FT%TZ)"
  echo "$STAGE_END" > "$DIR/end.txt"

  if (( FAILED > 0 )); then
    RC=2
  else
    RC=0
  fi

  echo \
"${STAGE},${INTENSITY},${COUNT},${INTERVAL},${STAGE_START},${STAGE_END},${RC}" \
  >> "$OUT/stage_timeline.csv"

  echo "Stage $STAGE completed. Failed: $FAILED"

done

date -u +%FT%TZ > "$OUT/attack_end.txt"

echo
echo "Attack completed."
echo "Observing MSO for ${POST_OBSERVE}s..."

sleep "$POST_OBSERVE"

date -u +%FT%TZ > "$OUT/observation_end.txt"

# ------------------------------------------
# Save Analyzer logs
# ------------------------------------------

echo "Saving Analyzer logs..."

for POD in "${ANALYZER_PODS[@]}"; do

  kubectl logs "$POD" \
    -n "$NS" \
    -c analyzer \
    --timestamps \
    --tail=-1 \
    > "$OUT/${POD}.log" \
    2> "$OUT/${POD}.stderr" || true

  grep -E \
    '\[MITM(-[ABC])?\].*(bookinfo|productpage)' \
    "$OUT/${POD}.log" \
    > "$OUT/${POD}.mitm.log" || true

done

echo "End UTC: $(date -u +%FT%TZ)" \
  >> "$OUT/experiment_info.txt"

echo
echo "======================================"
echo "Bookinfo MitM E3 Completed"
echo "Results: $OUT"
echo "======================================"
