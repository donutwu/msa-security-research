import csv
import json
import math
import subprocess
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

PROMETHEUS = "http://127.0.0.1:9090"
POD = "productpage-baseline-client"
URL = "http://productpage:9080/productpage"

DURATION = 3600
SAMPLE_INTERVAL = 60

OUT = Path("experiments/results/bookinfo/mitm/productpage_baseline")
OUT.mkdir(parents=True, exist_ok=True)

SELECTOR = (
    'destination_service_name="productpage",'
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

def query(promql):
    params = urllib.parse.urlencode({"query": promql})
    with urllib.request.urlopen(
        f"{PROMETHEUS}/api/v1/query?{params}", timeout=10
    ) as response:
        data = json.load(response)

    if data.get("status") != "success":
        raise RuntimeError(data)

    results = data["data"]["result"]
    if not results:
        return None

    value = float(results[0]["value"][1])
    return value if math.isfinite(value) else None

def send_request():
    cmd = [
        "kubectl", "exec", "-n", "default", POD,
        "--", "curl", "-sS", "-o", "/dev/null",
        "--max-time", "10",
        "-w", "%{http_code}",
        URL
    ]
    result = subprocess.run(
        cmd, capture_output=True, text=True, timeout=15
    )
    return result.returncode == 0 and result.stdout.strip() == "200"

def main():
    print("=== PRODUCTPAGE BASELINE ===", flush=True)
    print("Duration: 60 minutes", flush=True)

    # Confirm Prometheus is reachable.
    query("up")

    start = time.monotonic()
    end = start + DURATION
    next_request = start
    next_sample = start + SAMPLE_INTERVAL

    samples = []
    success = 0
    failures = 0

    while time.monotonic() < end:
        now = time.monotonic()

        if now >= next_request:
            try:
                if send_request():
                    success += 1
                else:
                    failures += 1
            except Exception:
                failures += 1

            next_request += 1
            if next_request < time.monotonic():
                next_request = time.monotonic() + 1

        now = time.monotonic()

        if now >= next_sample:
            minute = round((next_sample - start) / 60)

            try:
                latency = query(QUERY_LATENCY)
                rps = query(QUERY_RATE)
            except Exception as exc:
                print(f"Minute {minute}: query error: {exc}", flush=True)
                latency = None
                rps = None

            if (
                latency is not None
                and rps is not None
                and rps > 0.001
            ):
                samples.append({
                    "minute": minute,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "latency_ms": latency,
                    "rps": rps
                })
                print(
                    f"[Minute {minute:02d}] "
                    f"Latency={latency:.6f} ms "
                    f"RPS={rps:.4f}",
                    flush=True
                )
            else:
                print(f"[Minute {minute:02d}] No valid metric", flush=True)

            next_sample += SAMPLE_INTERVAL

        time.sleep(0.05)

    # Capture the final minute if the loop ended at 60 minutes.
    if next_sample <= end + SAMPLE_INTERVAL / 2:
        try:
            latency = query(QUERY_LATENCY)
            rps = query(QUERY_RATE)
            if latency is not None and rps is not None and rps > 0.001:
                samples.append({
                    "minute": 60,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "latency_ms": latency,
                    "rps": rps
                })
        except Exception as exc:
            print(f"Final sample error: {exc}", flush=True)

    with (OUT / "latency_samples.csv").open("w", newline="") as f:
        writer = csv.DictWriter(
            f, fieldnames=["minute", "timestamp", "latency_ms", "rps"]
        )
        writer.writeheader()
        writer.writerows(samples)

    values = [s["latency_ms"] for s in samples]

    if len(values) < 50:
        raise RuntimeError(
            f"Only {len(values)} valid samples; baseline rejected."
        )

    mu = sum(values) / len(values)
    sigma = math.sqrt(
        sum((v - mu) ** 2 for v in values) / len(values)
    )

    baseline = {
        "project": "bookinfo",
        "service": "productpage",
        "duration_seconds": DURATION,
        "valid_samples": len(values),
        "success_requests": success,
        "failed_requests": failures,
        "mu_ms": mu,
        "sigma_ms": sigma,
        "sigma_effective_ms": max(0.1, sigma)
    }

    with (OUT / "baseline.json").open("w") as f:
        json.dump(baseline, f, indent=2)

    print("\n========== FINAL RESULT ==========")
    print(f"Mu    = {mu:.6f} ms")
    print(f"Sigma = {sigma:.6f} ms")
    print(f"Valid samples = {len(values)}")
    print(f"Success = {success}")
    print(f"Failures = {failures}")
    print(f"Output = {OUT}")

if __name__ == "__main__":
    main()
