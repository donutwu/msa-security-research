import csv
import json
import math
import subprocess
import time
import urllib.parse
import urllib.request
from pathlib import Path
from datetime import datetime, timezone

NAMESPACE = "default"
POD = "productpage-v1-6f855f9658-bd7kl"
CONTAINER = "debugger-l68l2"
URL = "http://details:9080/details/0"

PROMETHEUS = "http://127.0.0.1:9090"

DURATION = 3600
INTERVAL = 1
SAMPLE_INTERVAL = 60

OUT = Path("experiments/results/bookinfo/mitm/baseline")
OUT.mkdir(parents=True, exist_ok=True)

SELECTOR = (
    'destination_service_name="details",'
    'destination_workload_namespace="default",'
    'reporter="destination"'
)

SUM = f"istio_request_duration_milliseconds_sum{{{SELECTOR}}}"
COUNT = f"istio_requests_total{{{SELECTOR}}}"

QUERY_LATENCY = (
    f"sum(rate({SUM}[1m])) / "
    f"clamp_min(sum(rate({COUNT}[1m])), 0.000001)"
)

QUERY_RATE = f"sum(rate({COUNT}[1m]))"

def prom_query(query):
    params = urllib.parse.urlencode({"query": query})
    url = f"{PROMETHEUS}/api/v1/query?{params}"

    with urllib.request.urlopen(url, timeout=10) as response:
        data = json.load(response)

    if data.get("status") != "success":
        raise RuntimeError(f"Prometheus query failed: {data}")

    results = data["data"]["result"]
    if not results:
        return None

    return float(results[0]["value"][1])

def send_request():
    cmd = [
        "kubectl", "exec", "-n", NAMESPACE,
        POD, "-c", CONTAINER, "--",
        "curl", "-sS", "-o", "/dev/null",
        "--max-time", "10",
        "-w", "%{http_code}",
        URL
    ]

    result = subprocess.run(
        cmd, capture_output=True, text=True, timeout=15
    )

    return result.returncode == 0 and result.stdout.strip() == "200"

def mean(values):
    return sum(values) / len(values)

def stddev(values):
    mu = mean(values)
    return math.sqrt(
        sum((x - mu) ** 2 for x in values) / len(values)
    )

def main():
    print("=== MSO MITM BASELINE TEST ===", flush=True)
    print("Duration: 60 minutes", flush=True)
    print("Target: details", flush=True)
    print("Metric: Istio request latency", flush=True)

    # Confirm Prometheus is reachable before running.
    prom_query("up")

    start = time.monotonic()
    end = start + DURATION
    next_sample = start + SAMPLE_INTERVAL
    next_request = start

    samples = []
    success = 0
    failure = 0

    while time.monotonic() < end:
        now = time.monotonic()

        if now >= next_request:
            try:
                if send_request():
                    success += 1
                else:
                    failure += 1
            except Exception as exc:
                failure += 1
                print(f"Request error: {exc}", flush=True)

            next_request += INTERVAL
            if next_request < time.monotonic():
                next_request = time.monotonic() + INTERVAL

        now = time.monotonic()

        if now >= next_sample:
            minute = len(samples) + 1

            try:
                latency = prom_query(QUERY_LATENCY)
                rps = prom_query(QUERY_RATE)
            except Exception as exc:
                print(f"Prometheus error: {exc}", flush=True)
                latency = None
                rps = None

            if (
                latency is not None
                and math.isfinite(latency)
                and rps is not None
                and rps > 0
            ):
                samples.append({
                    "minute": minute,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "latency_ms": latency,
                    "rps": rps
                })

                print(
                    f"[Minute {minute:02d}] "
                    f"Latency={latency:.4f} ms "
                    f"RPS={rps:.4f}",
                    flush=True
                )
            else:
                print(
                    f"[Minute {minute:02d}] No valid metric",
                    flush=True
                )

            next_sample += SAMPLE_INTERVAL

        time.sleep(0.05)

    csv_path = OUT / "latency_samples.csv"

    with csv_path.open("w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["minute", "timestamp", "latency_ms", "rps"]
        )
        writer.writeheader()
        writer.writerows(samples)

    values = [s["latency_ms"] for s in samples]

    if len(values) < 50:
        raise RuntimeError(
            f"Only {len(values)} valid samples; "
            "baseline rejected (minimum 50)."
        )

    baseline = {
        "project": "bookinfo",
        "service": "details",
        "duration_seconds": DURATION,
        "valid_samples": len(values),
        "success_requests": success,
        "failed_requests": failure,
        "mu_ms": mean(values),
        "sigma_ms": stddev(values),
        "sigma_effective_ms": max(0.1, stddev(values))
    }

    with (OUT / "baseline.json").open("w") as f:
        json.dump(baseline, f, indent=2)

    print("\n========== FINAL RESULT ==========")
    print(f"Mu    = {baseline['mu_ms']:.6f} ms")
    print(f"Sigma = {baseline['sigma_ms']:.6f} ms")
    print(f"Valid samples = {len(values)}")
    print(f"Success = {success}")
    print(f"Failures = {failure}")
    print(f"Output = {OUT}")
    print("==================================")

if __name__ == "__main__":
    main()
