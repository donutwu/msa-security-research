import csv
import statistics
import subprocess
import time
from pathlib import Path

POD = "productpage-baseline-client"
NAMESPACE = "default"
URL = "http://productpage:9080/productpage"

COUNTS = [1, 5, 10, 15, 25]
INTERVAL = 0.2
COOLDOWN = 10

OUT = Path("experiments/results/bookinfo/mitm/request_latency")
OUT.mkdir(parents=True, exist_ok=True)

all_requests = []
summary = []

for count in COUNTS:
    print(f"\n========== NORMAL {count}R ==========", flush=True)

    script = f"""
i=1
while [ "$i" -le {count} ]; do
    curl -sS --max-time 10 -o /dev/null \
      -w "$i,%{{http_code}},%{{time_total}}\\n" \
      "{URL}"
    i=$((i+1))
    if [ "$i" -le {count} ]; then
        sleep {INTERVAL}
    fi
done
"""

    result = subprocess.run(
        [
            "kubectl", "exec", "-n", NAMESPACE,
            POD, "-c", POD, "--",
            "sh", "-c", script
        ],
        capture_output=True,
        text=True,
        timeout=120
    )

    if result.returncode != 0:
        print("ERROR:", result.stderr, flush=True)
        raise RuntimeError(f"{count}R test failed")

    values = []

    for line in result.stdout.splitlines():
        fields = line.strip().split(",")

        if len(fields) != 3:
            continue

        request_id, status, seconds = fields
        latency_ms = float(seconds) * 1000

        print(
            f"Request {request_id:>2}: "
            f"HTTP {status}, {latency_ms:.3f} ms",
            flush=True
        )

        all_requests.append({
            "target_count": count,
            "request_id": request_id,
            "http_status": status,
            "latency_ms": round(latency_ms, 6)
        })

        if status == "200":
            values.append(latency_ms)

    if len(values) != count:
        raise RuntimeError(
            f"{count}R: expected {count} successful requests, "
            f"got {len(values)}"
        )

    avg = statistics.mean(values)
    median = statistics.median(values)

    summary.append({
        "request_count": count,
        "success": len(values),
        "mean_ms": round(avg, 6),
        "median_ms": round(median, 6),
        "min_ms": round(min(values), 6),
        "max_ms": round(max(values), 6)
    })

    print(f"Average Latency = {avg:.4f} ms", flush=True)
    print(f"Median Latency  = {median:.4f} ms", flush=True)

    if count != COUNTS[-1]:
        time.sleep(COOLDOWN)

with (OUT / "requests.csv").open(
    "w", newline="", encoding="utf-8"
) as f:
    writer = csv.DictWriter(
        f, fieldnames=list(all_requests[0].keys())
    )
    writer.writeheader()
    writer.writerows(all_requests)

with (OUT / "summary.csv").open(
    "w", newline="", encoding="utf-8"
) as f:
    writer = csv.DictWriter(
        f, fieldnames=list(summary[0].keys())
    )
    writer.writeheader()
    writer.writerows(summary)

print("\n========== FINAL SUMMARY ==========", flush=True)

for row in summary:
    print(
        f"{row['request_count']:>2}R | "
        f"Mean = {row['mean_ms']:.4f} ms | "
        f"Median = {row['median_ms']:.4f} ms",
        flush=True
    )

print(f"\nResults saved to: {OUT}", flush=True)
