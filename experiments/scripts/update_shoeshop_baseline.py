#!/usr/bin/env python3

import json
import math
import sys
from pathlib import Path
from datetime import datetime, timezone

import requests

PROMETHEUS = "http://localhost:9090"
BASELINE_FILE = Path("experiments/baselines/ddos_baseline.json")
SERVICE = "default/product-service"

RPS_QUERY = '''
sum(
  rate(
    istio_requests_total{
      destination_workload="product-service",
      destination_workload_namespace="default",
      reporter="destination"
    }[1m]
  )
)
'''

def main():
    if len(sys.argv) != 3:
        print("Usage: python3 update_shoeshop_baseline.py START_UTC END_UTC")
        print("Example: ... 2026-11-12T08:00:00Z 2026-11-12T09:00:00Z")
        sys.exit(1)

    start = datetime.fromisoformat(sys.argv[1].replace("Z", "+00:00"))
    end = datetime.fromisoformat(sys.argv[2].replace("Z", "+00:00"))

    if start.tzinfo is None or end.tzinfo is None:
        raise ValueError("Timestamps must include timezone")

    # ���������}�l�P�����U 5 ����
    sample_start = start.timestamp() + 300
    sample_end = end.timestamp() - 300

    if sample_end <= sample_start:
        raise ValueError("Experiment must be longer than 10 minutes")

    response = requests.get(
        f"{PROMETHEUS}/api/v1/query_range",
        params={
            "query": RPS_QUERY,
            "start": sample_start,
            "end": sample_end,
            "step": "15s",
        },
        timeout=30,
    )
    response.raise_for_status()

    result = response.json()

    if result.get("status") != "success":
        raise RuntimeError(result)

    series = result["data"]["result"]

    if len(series) != 1:
        raise RuntimeError(
            f"Expected one RPS series, received {len(series)}"
        )

    values = [
        float(value)
        for _, value in series[0]["values"]
        if math.isfinite(float(value))
    ]

    if len(values) < 20:
        raise RuntimeError("Insufficient Prometheus samples")

    mu = sum(values) / len(values)

    sigma = math.sqrt(
        sum((value - mu) ** 2 for value in values) / len(values)
    )

    if sigma <= 0:
        raise RuntimeError("Invalid sigma: must be greater than zero")

    print(f"Samples: {len(values)}")
    print(f"Mean RPS (mu): {mu:.6f}")
    print(f"Stddev RPS (sigma): {sigma:.6f}")

    with BASELINE_FILE.open("r", encoding="utf-8") as f:
        baseline = json.load(f)

    baseline[SERVICE] = {
        "mu": round(mu, 6),
        "sigma": round(sigma, 6),
    }

    # ���l�g�J�A���K�g�J�L�{�y�� JSON �l�a
    temp_file = BASELINE_FILE.with_suffix(".json.tmp")

    with temp_file.open("w", encoding="utf-8") as f:
        json.dump(baseline, f, indent=2, ensure_ascii=False)
        f.write("\n")

    temp_file.replace(BASELINE_FILE)

    print(f"Updated: {BASELINE_FILE}")
    print(f"Service: {SERVICE}")

if __name__ == "__main__":
    main()
