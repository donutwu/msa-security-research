#!/usr/bin/env bash
set -Eeuo pipefail

SCENARIO="${1:-}"

case "$SCENARIO" in
  E1|E2-1|E2-2|E2-3) ;;
  *)
    echo "Usage: $0 {E1|E2-1|E2-2|E2-3}"
    exit 1
    ;;
esac

# ==========================================
# Configuration
# ==========================================

NS="${NS:-default}"

SOURCE_SELECTOR="${SOURCE_SELECTOR:-app=details,version=v1}"
SOURCE_CONTAINER="${SOURCE_CONTAINER:-mitm-curl-client}"

HTTP_TARGET="${HTTP_TARGET:-http://productpage:9080/productpage}"
HTTPS_TARGET="${HTTPS_TARGET:-https://productpage:9443/productpage}"

TLS_CA_FILE="${TLS_CA_FILE:-experiments/configs/bookinfo/mitm/backups/e2-1/ca.crt}"
POD_CA_PATH="/tmp/mso-e2-1-ca.crt"

OUT="${OUT:-experiments/results/bookinfo/mitm/${SCENARIO}}"

REQUEST_STEPS=(1 5 10 15 25)

INTERVAL="${INTERVAL:-0.2}"
COOLDOWN="${COOLDOWN:-90}"
OBSERVE_WAIT="${OBSERVE_WAIT:-45}"
TIMEOUT="${TIMEOUT:-5}"

# ==========================================
# Check dependencies
# ==========================================

for CMD in kubectl date; do
  command -v "$CMD" >/dev/null || {
    echo "ERROR: Missing command: $CMD"
    exit 1
  }
done

# ==========================================
# Find details-v1 Pod
# ==========================================

SOURCE_POD="$(
  kubectl get pods -n "$NS" \
    -l "$SOURCE_SELECTOR" \
    --field-selector=status.phase=Running \
    -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}' |
    head -n 1
)"

if [[ -z "$SOURCE_POD" ]]; then
  echo "ERROR: details-v1 Pod not found."
  echo "Selector: $SOURCE_SELECTOR"
  kubectl get pods -n "$NS" --show-labels
  exit 1
fi

echo "Source Pod: $SOURCE_POD"

# ==========================================
# Verify curl
# ==========================================

kubectl exec -n "$NS" "$SOURCE_POD" \
  -c "$SOURCE_CONTAINER" -- \
  curl --version >/dev/null || {
    echo "ERROR: curl unavailable in details container."
    exit 1
  }

# ==========================================
# Find MSO Analyzer Pods
# ==========================================

mapfile -t ANALYZER_PODS < <(
  kubectl get pods -n "$NS" \
    -l app=mso-security-analyzer \
    -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}'
)

if (( ${#ANALYZER_PODS[@]} == 0 )); then
  echo "ERROR: No MSO Analyzer Pods found."
  exit 1
fi

# ==========================================
# Dynamic scenario selection
# ==========================================

TARGET="$HTTP_TARGET"
CURL_TLS_ARGS=()

case "$SCENARIO" in

  E1)
    echo "Scenario: E1 - No additional TLS protection"
    ;;

  E2-1)
    echo "Scenario: E2-1 - TLS protection"
    TARGET="$HTTPS_TARGET"

    if [[ ! -s "$TLS_CA_FILE" ]]; then
      echo "ERROR: CA certificate not found:"
      echo "$TLS_CA_FILE"
      exit 1
    fi

    echo "Copying CA certificate into details-v1..."

    kubectl exec -i -n "$NS" "$SOURCE_POD" \
      -c "$SOURCE_CONTAINER" -- \
      sh -c "cat > '$POD_CA_PATH'" < "$TLS_CA_FILE"

    CURL_TLS_ARGS=(--cacert "$POD_CA_PATH")

    echo "Verifying HTTPS connection..."

    kubectl exec -n "$NS" "$SOURCE_POD" \
      -c "$SOURCE_CONTAINER" -- \
      curl -sS \
        --max-time "$TIMEOUT" \
        --cacert "$POD_CA_PATH" \
        -o /dev/null \
        --fail \
        "$TARGET"

    echo "HTTPS certificate verification passed."
    ;;

  E2-2)
    echo "Scenario: E2-2"
    ;;

  E2-3)
    echo "Scenario: E2-3"
    ;;

esac

# ==========================================
# Prevent overwriting existing results
# ==========================================

for COUNT in "${REQUEST_STEPS[@]}"; do
  DIR="$OUT/${COUNT}req"

  if [[ -e "$DIR" ]]; then
    echo "ERROR: Existing results: $DIR"
    exit 1
  fi
done

mkdir -p "$OUT"

# ==========================================
# Experiment metadata
# ==========================================

{
  echo "Scenario: $SCENARIO"
  echo "Source Pod: $SOURCE_POD"
  echo "Source Selector: $SOURCE_SELECTOR"
  echo "Target: $TARGET"
  echo "Request Steps: ${REQUEST_STEPS[*]}"
  echo "Interval: $INTERVAL"
  echo "Cooldown: $COOLDOWN"
  echo "Observe Wait: $OBSERVE_WAIT"
  echo "Start UTC: $(date -u +%FT%TZ)"
} > "$OUT/experiment_info.txt"

echo
echo "========================================="
echo " Bookinfo MitM $SCENARIO"
echo "========================================="
echo "Source : $SOURCE_POD"
echo "Target : $TARGET"
echo "Counts : ${REQUEST_STEPS[*]}"
echo "Output : $OUT"
echo "========================================="

# ==========================================
# E2-1 HTTP bypass check
# ==========================================

if [[ "$SCENARIO" == "E2-1" ]]; then

  echo
  echo "Checking original HTTP 9080 endpoint..."

  set +e

  BYPASS_RESULT="$(
    kubectl exec -n "$NS" "$SOURCE_POD" \
      -c "$SOURCE_CONTAINER" -- \
      curl -sS \
        --max-time "$TIMEOUT" \
        -o /dev/null \
        -w '%{http_code}' \
        "$HTTP_TARGET" 2>&1
  )"

  BYPASS_RC=$?

  set -e

  {
    echo "Target: $HTTP_TARGET"
    echo "Result: $BYPASS_RESULT"
    echo "Exit Code: $BYPASS_RC"
  } > "$OUT/http_bypass_check.txt"

  echo "HTTP bypass result: $BYPASS_RESULT"

  if [[ "$BYPASS_RC" -eq 0 &&
        "$BYPASS_RESULT" == "200" ]]; then
    echo "WARNING: HTTP 9080 remains accessible."
  fi

fi

# ==========================================
# Run experiment
# ==========================================

for i in "${!REQUEST_STEPS[@]}"; do

  COUNT="${REQUEST_STEPS[$i]}"
  DIR="$OUT/${COUNT}req"

  mkdir -p "$DIR"

  echo
  echo "========================================="
  echo " ${SCENARIO}-${COUNT} START"
  echo "========================================="

  date -u +%FT%TZ | tee "$DIR/start.txt"

  echo \
    "timestamp_utc,request_no,http_code,time_total_s,exit_code" \
    > "$DIR/requests.csv"

  for (( j=1; j<=COUNT; j++ )); do

    TIMESTAMP="$(date -u +%FT%TZ)"

    set +e

    RESULT="$(
      kubectl exec -n "$NS" "$SOURCE_POD" \
        -c "$SOURCE_CONTAINER" -- \
        curl -sS \
          --max-time "$TIMEOUT" \
          -o /dev/null \
          -w '%{http_code},%{time_total}' \
          "${CURL_TLS_ARGS[@]}" \
          "$TARGET"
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

    if (( j < COUNT )); then
      sleep "$INTERVAL"
    fi

  done

  date -u +%FT%TZ | tee "$DIR/end.txt"

  echo "Waiting ${OBSERVE_WAIT}s for MSO..."
  sleep "$OBSERVE_WAIT"

  START_TIME="$(cat "$DIR/start.txt")"

  for POD in "${ANALYZER_PODS[@]}"; do

    kubectl logs "$POD" \
      -n "$NS" \
      -c analyzer \
      --timestamps \
      --since-time="$START_TIME" \
      > "$DIR/${POD}.log" \
      2> "$DIR/${POD}.stderr" || {
        echo "WARNING: Failed to save logs from $POD"
      }

  done

  date -u +%FT%TZ > "$DIR/observation_end.txt"

  echo "Saved: $DIR"

  if (( i < ${#REQUEST_STEPS[@]} - 1 )); then
    echo "Cooling down ${COOLDOWN}s..."
    sleep "$COOLDOWN"
  fi

done

echo
echo "========================================="
echo " Bookinfo MitM $SCENARIO Completed"
echo "========================================="
echo "Results: $OUT"
