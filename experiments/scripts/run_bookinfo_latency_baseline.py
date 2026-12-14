#!/usr/bin/env python3
import csv
import json
import math
import pathlib
import subprocess
import time
from datetime import datetime, timezone

NAMESPACE = "default"
SOURCE_POD = "productpage-v1-6f855f9658-bd7kl"
DEBUG_CONTAINER = "debugger-l68l2"
TARGET_SERVICE = "details"
URL = "http://details:9080/details/0"

DURATION_SECONDS = 3600
INTERVAL_SECONDS = 1
SAMPLE_SECONDS = 60

OUT = pathlib.Path("experiments/results/bookinfo/mitm/latency_baseline")
OUT.mkdir(parents=True, exist_ok=True)

def utc_now():
    return datetime.now(timezone.utc).isoformat()

def request():
    cmd = [
        "kubectl", "exec", "-n", NAMESPACE,
        SOURCE_POD, "-c", DEBUG_CONTAINER,
        "--", "curl", "-sS", "-o", "/dev/null",
        "--max-time", "10",
        "-w", "%{http_code},%{time_total}",
        URL
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    if result.returncode != 0:
        return None, None
    try:
        status, latency = result.stdout.strip().split(",")
        return int(status), float(latency) * 1000
    except (ValueError, TypeError):
        return None, None

def mean(values):
    return sum(values) / len(values) if values else 0.0

def stddev(values):
    if not values:
        return 0.0
    mu = mean(values)
    return math.sqrt(sum((x - mu) ** 2 for x in values) / len(values))

def main():
    start_utc = utc_now()
    start = time.monotonic()
    end = start + DURATION_SECONDS

    rows = []
    all_latencies = []
    window_latencies = []
    window_requests = 0
    window_failures = 0
    next_sample = start + SAMPLE_SECONDS

    print("=== Bookinfo MITM Latency Baseline ===", flush=True)
    print("Source:", SOURCE_POD, flush=True)
    print("Target:", TARGET_SERVICE, flush=True)
    print("Duration: 60 minutes", flush=True)

    while time.monotonic() < end:
        cycle_start = time.monotonic()

        status, latency_ms = request()
        window_requests += 1

        if status == 200 and latency_ms is not None:
            window_latencies.append(latency_ms)
            all_latencies.append(latency_ms)
        else:
            window_failures += 1

        now = time.monotonic()

        if now >= next_sample or now >= end:
            minute = len(rows) + 1
            avg_ms = mean(window_latencies)

            rows.append({
                "minute": minute,
                "timestamp": utc_now(),
                "requests": window_requests,
                "success": len(window_latencies),
                "failures": window_failures,
                "avg_latency_ms": round(avg_ms, 6) if window_latencies else ""
            })

            print(
                f"[Minute {minute:02d}] "
                f"Requests={window_requests} "
                f"Success={len(window_latencies)} "
                f"Avg={avg_ms:.4f} ms",
                flush=True
            )

            window_latencies = []
            window_requests = 0
            window_failures = 0
            next_sample += SAMPLE_SECONDS

        sleep_time = INTERVAL_SECONDS - (time.monotonic() - cycle_start)
        if sleep_time > 0:
            time.sleep(min(sleep_time, max(0, end - time.monotonic())))

    if window_requests:
        rows.append({
            "minute": len(rows) + 1,
            "timestamp": utc_now(),
            "requests": window_requests,
            "success": len(window_latencies),
            "failures": window_failures,
            "avg_latency_ms": round(mean(window_latencies), 6) if window_latencies else ""
        })

    csv_path = OUT / "latency_samples.csv"
    with csv_path.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=[
            "minute", "timestamp", "requests",
            "success", "failures", "avg_latency_ms"
        ])
        writer.writeheader()
        writer.writerows(rows)

    valid_minutes = [
        float(r["avg_latency_ms"])
        for r in rows if r["avg_latency_ms"] != ""
    ]

    if not valid_minutes:
        raise RuntimeError("No successful requests. Baseline not generated.")

    baseline = {
        "project": "bookinfo",
        "namespace": NAMESPACE,
        "source": "productpage-v1",
        "service": TARGET_SERVICE,
        "duration_seconds": DURATION_SECONDS,
        "start_time": start_utc,
        "end_time": utc_now(),
        "total_success": len(all_latencies),
        "total_failures": sum(r["failures"] for r in rows),
        "mu_ms": round(mean(valid_minutes), 6),
        "sigma_ms": round(stddev(valid_minutes), 6),
        "request_weighted_mu_ms": round(mean(all_latencies), 6),
        "min_sigma_ms": 0.1
    }

    json_path = OUT / "baseline.json"
    with json_path.open("w") as f:
        json.dump(baseline, f, indent=2)

    print("\n========== BASELINE RESULT ==========")
    print(f"Mu (minute means): {baseline['mu_ms']:.6f} ms")
    print(f"Sigma: {baseline['sigma_ms']:.6f} ms")
    print(f"Request-weighted Mu: {baseline['request_weighted_mu_ms']:.6f} ms")
    print(f"Success: {baseline['total_success']}")
    print(f"Failures: {baseline['total_failures']}")
    print("CSV:", csv_path)
    print("JSON:", json_path)
    print("=====================================")

if __name__ == "__main__":
    main()
