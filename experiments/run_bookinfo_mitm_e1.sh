#!/usr/bin/env bash
set -Eeuo pipefail

# ============================================================
# Bookinfo MitM E1 - No Protection
# Source: details-v1
# Target: productpage
# Requests: 1, 5, 10, 15, 25
# ============================================================

NAMESPACE="${NAMESPACE:-default}"
ANALYZER_DEPLOY="${ANALYZER_DEPLOY:-mso-security-analyzer}"

SOURCE_LABEL="${SOURCE_LABEL:-app=details}"
SOURCE_CONTAINER="${SOURCE_CONTAINER:-details}"
DEBUG_IMAGE="${DEBUG_IMAGE:-curlimages/curl:8.12.1}"

URL="${URL:-http://productpage:9080/productpage}"

RESULTS_ROOT="${RESULTS_ROOT:-experiments/results/bookinfo/mitm/E1}"

COUNTS="${COUNTS:-1 5 10 15 25}"
INTERVAL="${INTERVAL:-0.2}"
OBSERVE_SECONDS="${OBSERVE_SECONDS:-45}"
COOLDOWN_SECONDS="${COOLDOWN_SECONDS:-330}"

mkdir -p "$RESULTS_ROOT"

command -v kubectl >/dev/null || {
    echo "ERROR: kubectl not found"
    exit 1
}

# ============================================================
# Find details Pod
# ============================================================

mapfile -t PODS < <(
    kubectl get pods -n "$NAMESPACE" \
        -l "$SOURCE_LABEL" \
        -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}'
)

if (( ${#PODS[@]} != 1 )); then
    echo "ERROR: Expected exactly one details Pod"
    exit 1
fi

SOURCE_POD="${PODS[0]}"

echo "=========================================="
echo " Bookinfo MitM E1 Attack"
echo "=========================================="
echo "Source Pod : $SOURCE_POD"
echo "Target URL : $URL"
echo "Counts     : $COUNTS"
echo "Results    : $RESULTS_ROOT"
echo "=========================================="

# ============================================================
# Execute experiments
# ============================================================

for COUNT in $COUNTS; do

    [[ "$COUNT" =~ ^[0-9]+$ ]] && (( COUNT > 0 )) || {
        echo "Invalid request count: $COUNT"
        exit 1
    }

    STAGE_DIR="$RESULTS_ROOT/${COUNT}req"
    mkdir -p "$STAGE_DIR"

    DEBUG_NAME="mitm-e1-$(date -u +%H%M%S)-${COUNT}"

    START_TIME="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "$START_TIME" > "$STAGE_DIR/start.txt"

    printf 'scenario,count,source_pod,url,interval_seconds,observe_seconds,debug_container\n' \
        > "$STAGE_DIR/metadata.csv"

    printf 'E1,%s,%s,%s,%s,%s,%s\n' \
        "$COUNT" "$SOURCE_POD" "$URL" \
        "$INTERVAL" "$OBSERVE_SECONDS" "$DEBUG_NAME" \
        >> "$STAGE_DIR/metadata.csv"

    echo ""
    echo "=========================================="
    echo " E1 Attack - ${COUNT} Requests"
    echo "=========================================="

    # Create ephemeral debug container
    kubectl debug -n "$NAMESPACE" "pod/$SOURCE_POD" \
        --image="$DEBUG_IMAGE" \
        --target="$SOURCE_CONTAINER" \
        --container="$DEBUG_NAME" \
        --attach=false \
        -- sh -c "sleep 3600" \
        > "$STAGE_DIR/debug_setup.log" 2>&1

    # Wait until debug container is ready
    READY=0

    for ATTEMPT in $(seq 1 30); do
        if kubectl exec -n "$NAMESPACE" \
            "$SOURCE_POD" -c "$DEBUG_NAME" \
            -- sh -c 'command -v curl >/dev/null' \
            >/dev/null 2>&1; then
            READY=1
            break
        fi
        sleep 1
    done

    if (( READY == 0 )); then
        echo "ERROR: Debug container not ready"
        exit 1
    fi

    # ========================================================
    # Attack requests
    # ========================================================

    printf 'request_index,http_code,time_total_seconds,exit_code\n' \
        > "$STAGE_DIR/requests.csv"

    kubectl exec -n "$NAMESPACE" \
        "$SOURCE_POD" -c "$DEBUG_NAME" \
        -- sh -c '
            COUNT="$1"
            INTERVAL="$2"
            URL="$3"

            i=1
            while [ "$i" -le "$COUNT" ]; do
                RESULT=$(curl --noproxy "*" -sS \
                    -o /dev/null \
                    --connect-timeout 3 \
                    --max-time 10 \
                    -w "%{http_code},%{time_total}" \
                    "$URL") 
                RC=$?

                if [ -z "$RESULT" ]; then
                    RESULT="000,0"
                fi

                printf "%s,%s,%s\n" "$i" "$RESULT" "$RC"

                if [ "$i" -lt "$COUNT" ]; then
                    sleep "$INTERVAL"
                fi

                i=$((i + 1))
            done
        ' sh "$COUNT" "$INTERVAL" "$URL" \
        > "$STAGE_DIR/requests.csv.tmp" \
        2> "$STAGE_DIR/request_errors.log"

    cat "$STAGE_DIR/requests.csv.tmp" \
        >> "$STAGE_DIR/requests.csv"

    rm -f "$STAGE_DIR/requests.csv.tmp"

    END_TIME="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "$END_TIME" > "$STAGE_DIR/end.txt"

    echo "Attack finished."
    echo "Observing MSO for ${OBSERVE_SECONDS}s..."

    sleep "$OBSERVE_SECONDS"

    OBSERVATION_END="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "$OBSERVATION_END" \
        > "$STAGE_DIR/observation_end.txt"

    # ========================================================
    # Collect MSO analyzer logs
    # ========================================================

    kubectl logs -n "$NAMESPACE" \
        "deployment/$ANALYZER_DEPLOY" \
        -c analyzer \
        --timestamps \
        --since-time="$START_TIME" \
        > "$STAGE_DIR/analyzer.log" \
        2> "$STAGE_DIR/log_errors.log" || true

    grep -E \
        'MITM-(A|B|C).*Service=productpage|\[MITM\].*Service: productpage' \
        "$STAGE_DIR/analyzer.log" \
        > "$STAGE_DIR/mitm_productpage.log" || true

    echo ""
    echo "Requests:"
    cat "$STAGE_DIR/requests.csv"

    echo ""
    echo "MSO Results:"
    cat "$STAGE_DIR/mitm_productpage.log"

    echo ""
    echo "Saved: $STAGE_DIR"

    # ========================================================
    # Cooldown between stages
    # ========================================================

    if [[ "$COUNT" != "${COUNTS##* }" ]]; then
        echo "Cooldown ${COOLDOWN_SECONDS}s..."
        sleep "$COOLDOWN_SECONDS"
    fi

done

echo ""
echo "=========================================="
echo " E1 Experiments Completed"
echo " Results: $RESULTS_ROOT"
echo "=========================================="
