#!/usr/bin/env bash
set -euo pipefail

NS="${NS:-default}"

DEPLOYMENT="order-service"

SOURCE_CONTAINER="${SOURCE_CONTAINER:-mitm-curl-client}"
HTTP_TARGET="${HTTP_TARGET:-http://order-service:8081/}"
TIMEOUT="${TIMEOUT:-10}"

BASE="experiments/results/shoe-shop/mitm/E3"
RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="$BASE/$RUN_ID"

# ------------------------------------------
# E3 Configuration
# LOW -> HIGH -> LOW
# ------------------------------------------

STAGE_REQUESTS=(10 40 10)
STAGE_INTERVALS=(12 3 12)
STAGE_NAMES=(LOW HIGH LOW)

STAGE_DURATION=120
POST_OBSERVE=180

echo "===== Shoe-Shop MitM E3 ====="

# ------------------------------------------
# Verify E2 defenses are disabled
# ------------------------------------------

TLS_ANNOTATION="$(
  kubectl get deployment "$DEPLOYMENT" -n "$NS" \
    -o jsonpath='{.metadata.annotations.security\.mso\.research/tls}'
)"

MTLS_ANNOTATION="$(
  kubectl get deployment "$DEPLOYMENT" -n "$NS" \
    -o jsonpath='{.metadata.annotations.security\.mso\.research/mtls}'
)"

if [[ -n "$TLS_ANNOTATION" || -n "$MTLS_ANNOTATION" ]]; then
  echo "ERROR: E2 Annotation remains."
  echo "TLS=$TLS_ANNOTATION"
  echo "mTLS=$MTLS_ANNOTATION"
  exit 1
fi

CONTAINERS="$(
  kubectl get deployment "$DEPLOYMENT" -n "$NS" \
    -o jsonpath='{.spec.template.spec.containers[*].name}'
)"

if [[ " $CONTAINERS " == *" mso-tls-proxy "* ]]; then
  echo "ERROR: E2-1 TLS Proxy remains."
  exit 1
fi

# Verify E2-2 STRICT mTLS policy removed

if kubectl get peerauthentication \
  mso-shoeshop-mitm-e2-2-strict \
  -n "$NS" >/dev/null 2>&1; then

  echo "ERROR: E2-2 STRICT mTLS policy remains."
  echo "Disable E2-2 before running E3."
  exit 1
fi

# ------------------------------------------
# Source Pod
# ------------------------------------------

SOURCE_POD="$(
  kubectl get pods -n "$NS" \
    -l io.kompose.service=product-service \
    -o jsonpath='{.items[0].metadata.name}'
)"

if [[ -z "$SOURCE_POD" ]]; then
  echo "ERROR: product-service Pod not found."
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

mkdir -p "$OUT"

START_UTC="$(date -u +%FT%TZ)"

cat > "$OUT/experiment_info.txt" <<INFO
Scenario: Shoe-Shop MitM E3
Description: LOW -> HIGH -> LOW
Source Pod: $SOURCE_POD
Source Container: $SOURCE_CONTAINER
Target: $HTTP_TARGET
Stage 1: LOW, 10 requests / 120 seconds
Stage 2: HIGH, 40 requests / 120 seconds
Stage 3: LOW, 10 requests / 120 seconds
Stage Intervals: 12s -> 3s -> 12s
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
echo "Stages: 10 -> 40 -> 10"
echo "Intervals: 12s -> 3s -> 12s"
echo "Results: $OUT"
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
  echo "Duration: ${STAGE_DURATION}s"
  echo "======================================"

  echo \
"timestamp_utc,request_no,http_code,time_total_s,exit_code,result" \
  > "$DIR/requests.csv"

  # Monotonic clock for scheduled requests

  STAGE_START_MONO="$(
    python3 -c 'import time; print(time.monotonic())'
  )"

  FAILED=0
  NON_2XX=0

  for (( j=1; j<=COUNT; j++ )); do

    # Supports fractional intervals such as 2.4s

    OFFSET="$(
      python3 - "$j" "$INTERVAL" <<'PY'
import sys

j = int(sys.argv[1])
interval = float(sys.argv[2])

print((j - 1) * interval)
PY
    )"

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

    if (( EXIT_CODE != 0 )); then

      STATUS="CURL_FAILED"
      FAILED=$((FAILED+1))

    elif [[ "$HTTP_CODE" =~ ^2[0-9][0-9]$ ]]; then

      STATUS="HTTP_2XX"

    else

      STATUS="HTTP_NON_2XX"
      NON_2XX=$((NON_2XX+1))

    fi

    echo \
"${TIMESTAMP},${j},${HTTP_CODE},${LATENCY},${EXIT_CODE},${STATUS}" \
    >> "$DIR/requests.csv"

    echo \
"Request ${j}/${COUNT}: HTTP=${HTTP_CODE}, exit=${EXIT_CODE}, status=${STATUS}"

  done

  # Wait until the 120-second stage boundary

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

  echo
  echo "Stage $STAGE completed."
  echo "Curl failures: $FAILED"
  echo "Non-2xx responses: $NON_2XX"

done

# ------------------------------------------
# Post Observation
# ------------------------------------------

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
    '\[MITM' \
    "$OUT/${POD}.log" \
    | grep -E 'shoe-shop|order-service' \
    > "$OUT/${POD}.mitm.log" || true

done

echo "End UTC: $(date -u +%FT%TZ)" \
  >> "$OUT/experiment_info.txt"

echo
echo "======================================"
echo "Shoe-Shop MitM E3 Completed"
echo "Results: $OUT"
echo "======================================"
