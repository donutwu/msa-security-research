#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/results/bookinfo/ddos/E3/burst"

mkdir -p "$OUT"

URL="http://192.168.49.2:31696/productpage"

echo "=== E3-1: Bookinfo Normal Traffic Burst ==="

date -Is | tee "$OUT/start_time.txt"

# Record MSO DDoS analysis logs
kubectl logs -f \
  -n default \
  -l app=mso-security-analyzer \
  -c analyzer \
  --timestamps \
  --tail=0 \
  | grep --line-buffered -E \
  '\[DDoS-A\] default/productpage|\[DDoS-B\] Service=productpage|\[DDoS\].*Service: productpage' \
  > "$OUT/mso.log" &

LOGGER_PID=$!

cleanup() {
  kill "$LOGGER_PID" 2>/dev/null || true
  wait "$LOGGER_PID" 2>/dev/null || true
}
trap cleanup EXIT

sleep 3

run_phase() {
  local name="$1"
  local qps="$2"
  local concurrency="$3"

  echo "=================================="
  echo "Phase: $name"
  echo "Target RPS: $qps"
  echo "Concurrency: $concurrency"
  echo "=================================="

  date -Is | tee "$OUT/${name}_start.txt"

  # Capture both stdout and stderr from Fortio
  fortio load \
    -qps "$qps" \
    -c "$concurrency" \
    -t 60s \
    "$URL" 2>&1 | tee "$OUT/${name}_fortio.txt"

  date -Is | tee "$OUT/${name}_end.txt"
}

# Phase 1: Normal baseline traffic
run_phase "baseline" 50 10

# Phase 2: Legitimate sudden traffic burst
run_phase "burst" 300 50

# Phase 3: Traffic recovery
run_phase "recovery" 50 10

date -Is | tee "$OUT/end_time.txt"

# Continue observing MSO for 30 seconds
sleep 30

echo "E3-1 completed."
