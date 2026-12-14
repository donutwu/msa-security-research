import csv
import json
import math
import statistics
import subprocess
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

PROMETHEUS = "http://127.0.0.1:9090"
POD = "productpage-baseline-client"
NAMESPACE = "default"
URL = "http://productpage:9080/productpage"

REQUEST_COUNT = 5
REPEATS = 3
REQUEST_INTERVAL = 0.2
COOLDOWN = 330

OUT = Path(
    "experiments/results/bookinfo/mitm/short_baseline_test"
)
OUT.mkdir(parents=True, exist_ok=True)

SELECTOR = (
    'destination_service_name="productpage",'
    'destination_workload_namespace="default",'
    'source_workload="productpage-baseline-client",'
    'reporter="destination"'
)

DURATION = (
    f"istio_request_duration_milliseconds_sum{{{SELECTOR}}}"
)
COUNT = f"istio_requests_total{{{SELECTOR}}}"

QUERY_LATENCY = (
    f"sum(rate({DURATION}[1m])) / "
    f"sum(rate({COUNT}[1m]))"
)
QUERY_REQUESTS = f"sum(increase({COUNT}[1m]))"


def query(promql):
    params = urllib.parse.urlencode({"query": promql})
    url = f"{PROMETHEUS}/api/v1/query?{params}"

    with urllib.request.urlopen(url, timeout=10) as resp:
        data = json.load(resp)

    if data.get("status") != "success":
        raise RuntimeError(data)

    results = data["data"]["result"]
    if not results:
        return None

    value = float(results[0]["value"][1])
    return value if math.isfinite(value) else None


def send_requests(n):
    # Run all requests inside the Pod, avoiding kubectl exec
    # startup overhead between individual requests.
    cmd = [
        "kubectl", "exec",
        "-n", NAMESPACE,
        POD,
        "-c", POD,
        "--", "sh", "-c",
        (
            f'i=0; while [ "$i" -lt {n} ]; do '
            'curl -sS -o /dev/null --max-time 10 '
            '-w "%{http_code}\\n" '
            f'"{URL}"; '
            'i=$((i+1)); '
            f'sleep {REQUEST_INTERVAL}; '
            'done'
        )
    ]

    result = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=120
    )

    codes = [
        x.strip()
        for x in result.stdout.splitlines()
        if x.strip()
    ]

    success = codes.count("200")

    if result.returncode != 0:
        print("kubectl error:", result.stderr, flush=True)

    print(f"HTTP codes: {codes}", flush=True)
    return success


def observe():
    # Observe at fixed offsets from the end of the burst.
    # Prefer the 35-second observation if it is valid.
    start = time.monotonic()

    for offset in (35, 45, 55):
        remaining = start + offset - time.monotonic()
        if remaining > 0:
            time.sleep(remaining)

        try:
            requests = query(QUERY_REQUESTS)
            latency = query(QUERY_LATENCY)
        except Exception as exc:
            print(f"  Observe +{offset}s error: {exc}", flush=True)
            continue

        print(
            f"  Observe +{offset}s: "
            f"requests={requests}, latency={latency}",
            flush=True
        )

        if (
            requests is not None
            and requests > 0.5
            and latency is not None
            and latency >= 0
        ):
            return latency, requests, offset

    return None, None, None


def main():
    query("up")

    print("=== MITM SHORT BASELINE PILOT ===", flush=True)
    print(f"Requests: {REQUEST_COUNT}", flush=True)
    print(f"Repeats: {REPEATS}", flush=True)
    print(f"Interval: {REQUEST_INTERVAL}s", flush=True)

    rows = []

    for repeat in range(1, REPEATS + 1):
        print(
            f"\n========== REPEAT {repeat} ==========",
            flush=True
        )

        success = send_requests(REQUEST_COUNT)

        latency, observed_requests, observe_offset = observe()

        # Reject the sample if the actual curl run failed.
        if success != REQUEST_COUNT:
            latency = None

        row = {
            "repeat": repeat,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "target_requests": REQUEST_COUNT,
            "http_success": success,
            "observed_requests_1m": observed_requests,
            "observe_offset_seconds": observe_offset,
            "latency_ms": latency
        }

        rows.append(row)

        print(
            f"Result: success={success}/{REQUEST_COUNT}, "
            f"T_obs={latency}",
            flush=True
        )

        # Keep runs isolated in the 1-minute metric window.
        if repeat < REPEATS:
            print("Cooldown...", flush=True)
            time.sleep(COOLDOWN)

    with (OUT / "samples_5r.csv").open(
        "w", newline="", encoding="utf-8"
    ) as f:
        writer = csv.DictWriter(
            f,
            fieldnames=list(rows[0].keys())
        )
        writer.writeheader()
        writer.writerows(rows)

    values = [
        x["latency_ms"]
        for x in rows
        if x["latency_ms"] is not None
    ]

    mu = statistics.mean(values) if values else None
    sigma = (
        statistics.pstdev(values)
        if len(values) >= 2 else None
    )

    result = {
        "type": "short_burst_normal_baseline_pilot",
        "request_count": REQUEST_COUNT,
        "request_interval_seconds": REQUEST_INTERVAL,
        "repeats": REPEATS,
        "valid_samples": len(values),
        "mu_ms": mu,
        "sigma_ms": sigma,
        "samples": rows
    }

    with (OUT / "summary_5r.json").open(
        "w", encoding="utf-8"
    ) as f:
        json.dump(result, f, indent=2)

    print("\n========== FINAL RESULT ==========")
    print(f"Valid samples: {len(values)}/{REPEATS}")
    print(f"Mu: {mu}")
    print(f"Sigma: {sigma}")
    print(f"Output: {OUT}", flush=True)

    if len(values) < REPEATS:
        print("WARNING: Incomplete pilot; do not adopt as baseline.")


if __name__ == "__main__":
    main()
