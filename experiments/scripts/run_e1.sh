
#!/usr/bin/env bash
set -euo pipefail

# Bookinfo DDoS E1
TARGET="http://192.168.49.2:31696/productpage"
OUT="experiments/results/bookinfo/ddos/E1"

DURATION="120s"
CONNECTIONS=100
COOLDOWN=120

RPS_STEPS=(50 100 200 300 500)

mkdir -p "$OUT"

echo "=================================="
echo "Bookinfo DDoS E1"
echo "RPS: ${RPS_STEPS[*]}"
echo "Duration: $DURATION"
echo "Cooldown: ${COOLDOWN}s"
echo "=================================="

for i in "${!RPS_STEPS[@]}"; do

    RPS="${RPS_STEPS[$i]}"
    DIR="$OUT/${RPS}rps"

    mkdir -p "$DIR"

    echo ""
    echo "===== E1-${RPS} START ====="

    date -u +%FT%TZ | tee "$DIR/start.txt"

    fortio load \
        -qps "$RPS" \
        -c "$CONNECTIONS" \
        -t "$DURATION" \
        "$TARGET" \
        2>&1 | tee "$DIR/fortio.txt"

    date -u +%FT%TZ | tee "$DIR/end.txt"

    echo "===== E1-${RPS} END ====="

    # �����@���q�����n�N�o
    if (( i < ${#RPS_STEPS[@]} - 1 )); then
        echo "Cooling down for ${COOLDOWN}s..."
        sleep "$COOLDOWN"
    fi

done

echo "Bookinfo E1 completed."
