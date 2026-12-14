#!/usr/bin/env bash
set -euo pipefail

SCENARIO="${1:-}"

case "$SCENARIO" in
  E1|E2-1|E2-2|E2-3)
    ;;
  *)
    echo "Usage: $0 {E1|E2-1|E2-2|E2-3}"
    exit 1
    ;;
esac

# Shoe-Shop target
TARGET="http://192.168.49.2:30082/api/product/all"

# Experiment results
OUT="experiments/results/shoe-shop/ddos/${SCENARIO}"

# Experiment parameters
DURATION="120s"
CONNECTIONS=100
COOLDOWN=120

RPS_STEPS=(100 250 500 1000 2000)

mkdir -p "$OUT"

# Check required commands
command -v fortio >/dev/null || {
  echo "ERROR: fortio not found."
  exit 1
}

command -v kubectl >/dev/null || {
  echo "ERROR: kubectl not found."
  exit 1
}

# Find MSO Analyzer Pods
mapfile -t ANALYZER_PODS < <(
  kubectl get pods -n default \
    -l app=mso-security-analyzer \
    -o jsonpath='{range .items[*]}{.metadata.name}{"\n"}{end}'
)

if (( ${#ANALYZER_PODS[@]} == 0 )); then
  echo "ERROR: No MSO Analyzer Pod found."
  exit 1
fi

# Save experiment information
{
  echo "Project: Shoe-Shop"
  echo "Scenario: $SCENARIO"
  echo "Service: product-service"
  echo "Namespace: default"
  echo "Target: $TARGET"
  echo "Duration: $DURATION"
  echo "Connections: $CONNECTIONS"
  echo "Cooldown: $COOLDOWN"
  echo "RPS: ${RPS_STEPS[*]}"
  echo "Baseline mu: 499.966669"
  echo "Baseline sigma: 0.285534"
  echo "Start UTC: $(date -u +%FT%TZ)"
} > "$OUT/experiment_info.txt"

echo "======================================"
echo "Shoe-Shop DDoS Experiment"
echo "Scenario: $SCENARIO"
echo "Target: $TARGET"
echo "RPS Steps: ${RPS_STEPS[*]}"
echo "======================================"

for i in "${!RPS_STEPS[@]}"; do

  RPS="${RPS_STEPS[$i]}"
  DIR="$OUT/${RPS}rps"

  mkdir -p "$DIR"

  echo
  echo "======================================"
  echo "Starting ${RPS} RPS"
  echo "======================================"

  # Record start time
  date -u +%FT%TZ | tee "$DIR/start.txt"

  # Run Fortio
  fortio load \
    -qps "$RPS" \
    -c "$CONNECTIONS" \
    -t "$DURATION" \
    "$TARGET" \
    2>&1 | tee "$DIR/fortio.txt"

  # Record end time
  date -u +%FT%TZ | tee "$DIR/end.txt"

  # Collect MSO Analyzer logs
  for POD in "${ANALYZER_PODS[@]}"; do

    kubectl logs "$POD" \
      -n default \
      -c analyzer \
      --timestamps \
      --tail=-1 \
      > "$DIR/${POD}.log" \
      2> "$DIR/${POD}.stderr" \
      || echo "WARNING: Failed to save logs from $POD"

  done

  echo
  echo "===== Fortio Summary ====="

  grep -E \
    'Code 200|Code 429|Code 500|Code 503|All done' \
    "$DIR/fortio.txt" || true

  echo
  echo "Completed ${RPS} RPS"

  # Cooldown
  if (( i < ${#RPS_STEPS[@]} - 1 )); then
    echo "Cooldown ${COOLDOWN}s..."
    sleep "$COOLDOWN"
  fi

done

echo
echo "======================================"
echo "Shoe-Shop ${SCENARIO} Completed"
echo "Results: $OUT"
echo "======================================"
