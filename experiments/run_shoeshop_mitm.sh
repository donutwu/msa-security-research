#!/usr/bin/env bash
set -Eeuo pipefail

# Shoe-Shop MitM proxy experiment: product-service -> order-service
# Same independent request stages as Bookinfo.
# This script DOES NOT enable/disable TLS, mTLS or MSO settings.
#
# Usage:
#   bash experiments/run_shoeshop_mitm.sh E1
#   bash experiments/run_shoeshop_mitm.sh E2-1
#   bash experiments/run_shoeshop_mitm.sh E2-2

SCENARIO="${1:-}"

case "$SCENARIO" in
  E1|E2-1|E2-2) ;;
  *)
    echo "Usage: $0 {E1|E2-1|E2-2}" >&2
    exit 2
    ;;
esac

# ==========================================
# Experiment Configuration
# ==========================================

NS="${NS:-default}"

SOURCE_LABEL="${SOURCE_LABEL:-io.kompose.service=product-service}"
SOURCE_CONTAINER="${SOURCE_CONTAINER:-mitm-curl-client}"

ANALYZER_LABEL="${ANALYZER_LABEL:-app=mso-security-analyzer}"
ANALYZER_CONTAINER="${ANALYZER_CONTAINER:-analyzer}"

HTTP_TARGET="${HTTP_TARGET:-http://order-service:8081/}"
HTTPS_TARGET="${HTTPS_TARGET:-}"

TLS_CA_FILE="${TLS_CA_FILE:-}"
POD_CA_PATH="/tmp/mso-shoeshop-mitm-ca.crt"

MTLS_POLICY_NAME="${MTLS_POLICY_NAME:-}"

REQUEST_DELAY="${REQUEST_DELAY:-0.2}"
COOLDOWN="${COOLDOWN:-90}"
POST_OBSERVE="${POST_OBSERVE:-45}"
PREFLIGHT_COOLDOWN="${PREFLIGHT_COOLDOWN:-150}"

CONNECT_TIMEOUT="${CONNECT_TIMEOUT:-3}"
TIMEOUT="${TIMEOUT:-10}"

read -r -a REQUEST_STEPS <<< "${REQUEST_STEPS:-1 5 10 15 25}"

OUT_BASE="${OUT_BASE:-experiments/results/shoe-shop/mitm}"
RUN_ID="${RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)}"
OUT="$OUT_BASE/$SCENARIO/$RUN_ID"

fatal() {
  echo "ERROR: $*" >&2
  exit 1
}

warn() {
  echo "WARNING: $*" >&2
}

for cmd in kubectl date awk grep sleep; do
  command -v "$cmd" >/dev/null 2>&1 \
    || fatal "Required command not found: $cmd"
done

((${#REQUEST_STEPS[@]} > 0)) \
  || fatal "REQUEST_STEPS is empty"

for n in "${REQUEST_STEPS[@]}"; do
  [[ "$n" =~ ^[1-9][0-9]*$ ]] \
    || fatal "Invalid request count: $n"
done

[[ "$HTTP_TARGET" == http://* ]] \
  || fatal "HTTP_TARGET must use http://"

[[ ! -e "$OUT" ]] \
  || fatal "Output already exists: $OUT"

# ==========================================
# Find Source Pod
# ==========================================

mapfile -t SOURCE_PODS < <(
  kubectl get pods -n "$NS" \
    -l "$SOURCE_LABEL" \
    --field-selector=status.phase=Running \
    -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}'
)

((${#SOURCE_PODS[@]} == 1)) \
  || fatal "Expected one running source Pod, found ${#SOURCE_PODS[@]}"

SOURCE_POD="${SOURCE_PODS[0]}"

kubectl exec -n "$NS" "$SOURCE_POD" \
  -c "$SOURCE_CONTAINER" -- curl --version >/dev/null \
  || fatal "curl unavailable in $SOURCE_POD/$SOURCE_CONTAINER"

# ==========================================
# Find Analyzer Pods
# ==========================================

mapfile -t ANALYZER_PODS < <(
  kubectl get pods -n "$NS" \
    -l "$ANALYZER_LABEL" \
    --field-selector=status.phase=Running \
    -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}'
)

((${#ANALYZER_PODS[@]} > 0)) \
  || fatal "No running MSO Analyzer Pods found"

# ==========================================
# Scenario Configuration
# ==========================================

TARGET="$HTTP_TARGET"
CURL_TLS_ARGS=()

if [[ "$SCENARIO" == "E2-1" ]]; then

  [[ "$HTTPS_TARGET" == https://* ]] \
    || fatal "E2-1 requires HTTPS_TARGET"

  [[ -n "$TLS_CA_FILE" && -s "$TLS_CA_FILE" ]] \
    || fatal "E2-1 requires TLS_CA_FILE"

  TARGET="$HTTPS_TARGET"

  kubectl exec -i -n "$NS" "$SOURCE_POD" \
    -c "$SOURCE_CONTAINER" -- \
    sh -c "cat > '$POD_CA_PATH'" < "$TLS_CA_FILE" \
    || fatal "Failed to copy CA certificate"

  CURL_TLS_ARGS=(--cacert "$POD_CA_PATH")

fi

if [[ "$SCENARIO" == "E2-2" ]]; then

  [[ -n "$MTLS_POLICY_NAME" ]] \
    || fatal "E2-2 requires MTLS_POLICY_NAME"

  MTLS_MODE="$(
    kubectl get peerauthentication.security.istio.io \
      "$MTLS_POLICY_NAME" -n "$NS" \
      -o jsonpath='{.spec.mtls.mode}' 2>/dev/null
  )" || fatal "PeerAuthentication not found"

  [[ "$MTLS_MODE" == "STRICT" ]] \
    || fatal "PeerAuthentication must use STRICT mode"

  # Policy selector and actual Envoy enforcement
  # must be verified separately.

fi

# ==========================================
# Create Result Directory
# ==========================================

mkdir -p "$OUT"

{
  echo "Scenario: $SCENARIO"
  echo "Project: shoe-shop"
  echo "Source: $SOURCE_POD / $SOURCE_CONTAINER"
  echo "Target: $TARGET"
  echo "HTTP target: $HTTP_TARGET"
  echo "HTTPS target: ${HTTPS_TARGET:-N/A}"
  echo "TLS CA: ${TLS_CA_FILE:-N/A}"
  echo "mTLS PeerAuthentication: ${MTLS_POLICY_NAME:-N/A}"
  echo "Request steps: ${REQUEST_STEPS[*]}"
  echo "Request delay: $REQUEST_DELAY"
  echo "Cooldown: $COOLDOWN"
  echo "Post observation: $POST_OBSERVE"
  echo "Analyzer Pods: ${ANALYZER_PODS[*]}"
  echo "Start UTC: $(date -u +%FT%TZ)"
  echo "Note: This script does not switch defenses or MSO C."
  echo "Note: HTTP 404 is recorded as HTTP_NON_2XX."
} > "$OUT/experiment_info.txt"

kubectl get pod "$SOURCE_POD" -n "$NS" \
  -o json > "$OUT/source_pod.json" \
  2> "$OUT/source_pod.stderr" || true

if [[ "$SCENARIO" == "E2-2" ]]; then

  kubectl get peerauthentication.security.istio.io \
    "$MTLS_POLICY_NAME" -n "$NS" -o yaml \
    > "$OUT/mtls_policy.yaml" \
    2> "$OUT/mtls_policy.stderr" || true

fi

# ==========================================
# E2-1 TLS Preflight
# ==========================================

if [[ "$SCENARIO" == "E2-1" ]]; then

  echo "Checking HTTPS endpoint and TLS certificate..."

  set +e

  TLS_PROBE="$(
    kubectl exec -n "$NS" "$SOURCE_POD" \
      -c "$SOURCE_CONTAINER" -- \
      curl --noproxy '*' -sS \
        --connect-timeout "$CONNECT_TIMEOUT" \
        --max-time "$TIMEOUT" \
        --cacert "$POD_CA_PATH" \
        -o /dev/null \
        -w 'HTTP=%{http_code} time=%{time_total}s' \
        "$TARGET" 2>&1
  )"

  TLS_RC=$?

  set -e

  printf 'tls_probe=%s\ntls_probe_exit=%s\n' \
    "$TLS_PROBE" "$TLS_RC" > "$OUT/tls_preflight.txt"

  echo "TLS probe: $TLS_PROBE (exit=$TLS_RC)"

  ((TLS_RC == 0)) \
    || fatal "HTTPS/TLS verification failed"

  echo "Checking original HTTP endpoint..."

  set +e

  HTTP_PROBE="$(
    kubectl exec -n "$NS" "$SOURCE_POD" \
      -c "$SOURCE_CONTAINER" -- \
      curl --noproxy '*' -sS \
        --connect-timeout "$CONNECT_TIMEOUT" \
        --max-time "$TIMEOUT" \
        -o /dev/null \
        -w '%{http_code}' \
        "$HTTP_TARGET" 2>&1
  )"

  HTTP_RC=$?

  set -e

  printf 'http_target=%s\nhttp_probe=%s\nhttp_probe_exit=%s\n' \
    "$HTTP_TARGET" "$HTTP_PROBE" "$HTTP_RC" \
    > "$OUT/http_bypass_check.txt"

  if ((HTTP_RC == 0)); then
    warn "Original HTTP endpoint remains reachable: $HTTP_PROBE"
  fi

  echo "Waiting ${PREFLIGHT_COOLDOWN}s..."
  sleep "$PREFLIGHT_COOLDOWN"

fi

# ==========================================
# Experiment Information
# ==========================================

echo "=========================================="
echo "Shoe-Shop MitM $SCENARIO"
echo "Source: $SOURCE_POD / $SOURCE_CONTAINER"
echo "Target: $TARGET"
echo "Request steps: ${REQUEST_STEPS[*]}"
echo "Output: $OUT"
echo "=========================================="

# ==========================================
# Execute Experiment
# ==========================================

for i in "${!REQUEST_STEPS[@]}"; do

  N="${REQUEST_STEPS[$i]}"
  DIR="$OUT/${N}req"

  mkdir -p "$DIR"

  echo
  echo "===== ${SCENARIO}-${N} START ====="

  START_UTC="$(date -u +%FT%TZ)"
  printf '%s\n' "$START_UTC" | tee "$DIR/start.txt"

  # Execute curl inside product-service Pod.
  # One kubectl exec per request-count stage.

  set +e

  kubectl exec -i -n "$NS" "$SOURCE_POD" \
    -c "$SOURCE_CONTAINER" -- \
    sh -s -- \
      "$N" \
      "$REQUEST_DELAY" \
      "$TARGET" \
      "$CONNECT_TIMEOUT" \
      "$TIMEOUT" \
      "${CURL_TLS_ARGS[@]}" <<'INNER_SH' 2>&1 | tee "$DIR/attack.txt"

count="$1"
delay="$2"
target="$3"
connect_timeout="$4"
timeout="$5"

shift 5

ok=0
http_error=0
transport_error=0
i=1

while [ "$i" -le "$count" ]; do

  timestamp="$(date -u +%FT%TZ)"

  response="$(
    curl --noproxy '*' \
      -sS \
      --connect-timeout "$connect_timeout" \
      --max-time "$timeout" \
      -o /dev/null \
      -w '%{http_code},%{time_total}' \
      "$@" "$target"
  )"

  rc=$?

  case "$response" in
    *,*)
      http="${response%%,*}"
      duration="${response#*,}"
      ;;
    *)
      http="000"
      duration="0"
      ;;
  esac

  if [ "$rc" -ne 0 ]; then

    status="TRANSPORT_ERROR"
    transport_error=$((transport_error + 1))

  else

    case "$http" in
      2??)
        status="HTTP_2XX"
        ok=$((ok + 1))
        ;;
      *)
        status="HTTP_NON_2XX"
        http_error=$((http_error + 1))
        ;;
    esac

  fi

  printf 'REQUEST,%s,%s,%s,%s,%s,%s\n' \
    "$timestamp" \
    "$i" \
    "$http" \
    "$duration" \
    "$rc" \
    "$status"

  i=$((i + 1))

  if [ "$i" -le "$count" ]; then
    sleep "$delay"
  fi

done

printf 'SUMMARY total=%s http_2xx=%s http_non_2xx=%s transport_errors=%s\n' \
  "$count" "$ok" "$http_error" "$transport_error"

INNER_SH

  ATTACK_RC=${PIPESTATUS[0]}

  set -e

  # ==========================================
  # Save Request Results
  # ==========================================

  printf '%s\n' "$ATTACK_RC" \
    > "$DIR/attack_exit_code.txt"

  echo 'timestamp_utc,request_index,http_code,time_total_seconds,curl_exit_code,result' \
    > "$DIR/requests.csv"

  awk -F, '$1 == "REQUEST" {
    print $2 "," $3 "," $4 "," $5 "," $6 "," $7
  }' "$DIR/attack.txt" >> "$DIR/requests.csv"

  ACTUAL_ROWS="$(
    awk -F, '$1 == "REQUEST" { n++ } END { print n+0 }' \
      "$DIR/attack.txt"
  )"

  date -u +%FT%TZ | tee "$DIR/end.txt"

  if ((ATTACK_RC != 0)) || ((ACTUAL_ROWS != N)); then
    fatal "Stage $N incomplete: exit=$ATTACK_RC rows=$ACTUAL_ROWS/$N"
  fi

  # ==========================================
  # Wait for MSO Observation
  # ==========================================

  echo "Observing MSO for ${POST_OBSERVE}s..."

  sleep "$POST_OBSERVE"

  date -u +%FT%TZ > "$DIR/observation_end.txt"

  # ==========================================
  # Save Analyzer Logs
  # ==========================================

  for POD in "${ANALYZER_PODS[@]}"; do

    kubectl logs "$POD" \
      -n "$NS" \
      -c "$ANALYZER_CONTAINER" \
      --timestamps \
      --tail=-1 \
      --since-time="$START_UTC" \
      > "$DIR/${POD}.log" \
      2> "$DIR/${POD}.stderr" || {
        warn "Log collection failed: $POD"
        continue
      }

    grep -E \
      '\[MITM-A\]|\[MITM-B\]|\[MITM-B-EDGE\]|\[MITM-C\]|\[MITM\]|\[RISK\]' \
      "$DIR/${POD}.log" \
      > "$DIR/${POD}.mitm.log" || true

    grep -E \
      '\[MITM\].*Project: shoe-shop.*Service: order-service' \
      "$DIR/${POD}.log" \
      > "$DIR/${POD}.shoeshop_final.log" || true

  done

  echo "===== ${SCENARIO}-${N} END ====="
  echo "Saved: $DIR"

  # ==========================================
  # Cooldown Between Stages
  # ==========================================

  if ((i < ${#REQUEST_STEPS[@]} - 1)); then

    echo "Cooldown ${COOLDOWN}s..."
    sleep "$COOLDOWN"

  fi

done

printf 'End UTC: %s\n' "$(date -u +%FT%TZ)" \
  >> "$OUT/experiment_info.txt"

echo
echo "Shoe-Shop MitM $SCENARIO completed."
echo "Results: $OUT"
echo "Verify HTTP codes, Istio labels and MSO C before comparing scenarios."

