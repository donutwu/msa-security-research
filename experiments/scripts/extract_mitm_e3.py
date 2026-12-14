#!/usr/bin/env python3

import csv
import re
import sys
from pathlib import Path
from datetime import datetime, timezone
from statistics import mean

ROOT = Path("experiments/results/bookinfo/mitm/E3")

if not ROOT.is_dir():
    sys.exit(f"ERROR: E3 directory not found: {ROOT}")


def parse_time(value):
    value = value.strip()

    # Kubernetes timestamps may contain 9-digit nanoseconds.
    match = re.match(
        r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)"
        r"(?:\.(\d+))?(Z|[+-]\d\d:\d\d)$",
        value,
    )

    if not match:
        raise ValueError(f"Invalid timestamp: {value}")

    base, fraction, offset = match.groups()
    fraction = (fraction or "")[:6].ljust(6, "0")

    return datetime.fromisoformat(
        f"{base}.{fraction}{'+00:00' if offset == 'Z' else offset}"
    )


def read_single_time(path):
    return parse_time(path.read_text().strip())


def read_stages():
    stages = []

    with (ROOT / "stage_timeline.csv").open(newline="") as f:
        for row in csv.DictReader(f):
            stages.append({
                "stage": int(row["stage"]),
                "intensity": row["intensity"],
                "requests": int(row["requests"]),
                "start": parse_time(row["start_utc"]),
                "end": parse_time(row["end_utc"]),
            })

    return stages


stages = read_stages()
attack_start = stages[0]["start"]
attack_end = read_single_time(ROOT / "attack_end.txt")
observation_end = read_single_time(ROOT / "observation_end.txt")

# Matches the final MSO MITM risk log.
# Example:
# [MITM] Project: bookinfo | Namespace: default |
# Service: productpage | C: 1.00 | A: 0.05 |
# B: 0.04 | Final Risk: 0.05

NUMBER = r"[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?"

PATTERN = re.compile(
    r"\[MITM\]\s*"
    r"Project:\s*bookinfo\s*\|\s*"
    r"Namespace:\s*default\s*\|\s*"
    r"Service:\s*productpage\s*\|\s*"
    rf"C\s*\(Configuration factor\):\s*({NUMBER})\s*\|\s*"
    rf"A\s*\(Anomaly score\):\s*({NUMBER})\s*\|\s*"
    rf"B\s*\(Bottleneck score\):\s*({NUMBER})\s*\|\s*"
    rf"Final Risk:\s*({NUMBER})"
)

def classify(timestamp):
    for stage in stages:
        if stage["start"] <= timestamp < stage["end"]:
            return stage["stage"], stage["intensity"]

    if attack_end <= timestamp <= observation_end:
        return 4, "POST"

    return None, None


records = []
seen = set()

log_files = sorted(ROOT.glob("*.log"))
log_files = [
    p for p in log_files
    if not p.name.endswith(".mitm.log")
]

if not log_files:
    sys.exit("ERROR: No Analyzer log files found.")

for log_path in log_files:
    with log_path.open(errors="replace") as f:
        for line in f:
            match = PATTERN.search(line)
            if not match:
                continue

            timestamp_text = line.split(maxsplit=1)[0]

            try:
                timestamp = parse_time(timestamp_text)
            except ValueError:
                continue

            if not (attack_start <= timestamp <= observation_end):
                continue

            stage, intensity = classify(timestamp)

            if stage is None:
                continue

            c, a, b, risk = map(float, match.groups())

            # Prevent identical log entries from being counted twice.
            key = (
                timestamp_text,
                c, a, b, risk
            )

            if key in seen:
                continue

            seen.add(key)

            records.append({
                "timestamp_utc": timestamp.isoformat(
                    timespec="milliseconds"
                ),
                "elapsed_seconds": round(
                    (timestamp - attack_start).total_seconds(), 3
                ),
                "stage": stage,
                "intensity": intensity,
                "A": a,
                "B": b,
                "C": c,
                "R": risk,
            })


records.sort(key=lambda r: r["elapsed_seconds"])

if not records:
    sys.exit(
        "ERROR: No valid E3 MITM samples found.\n"
        "Check Analyzer log format and timestamps."
    )


def write_csv(path, rows, columns):
    with path.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


columns = [
    "timestamp_utc",
    "elapsed_seconds",
    "stage",
    "intensity",
    "A", "B", "C", "R"
]

write_csv(ROOT / "mso_all.csv", records, columns)

summary = []

for stage in [1, 2, 3, 4]:
    subset = [r for r in records if r["stage"] == stage]

    if not subset:
        continue

    summary.append({
        "stage": stage,
        "intensity": subset[0]["intensity"],
        "samples": len(subset),
        "A_mean": round(mean(r["A"] for r in subset), 4),
        "B_mean": round(mean(r["B"] for r in subset), 4),
        "C_mean": round(mean(r["C"] for r in subset), 4),
        "R_mean": round(mean(r["R"] for r in subset), 4),
        "R_max": round(max(r["R"] for r in subset), 4),
        "R_last": subset[-1]["R"],
    })

write_csv(
    ROOT / "mso_summary.csv",
    summary,
    [
        "stage", "intensity", "samples",
        "A_mean", "B_mean", "C_mean",
        "R_mean", "R_max", "R_last"
    ]
)

print("\n===== Bookinfo MitM E3 Extraction =====")
print(f"Total samples: {len(records)}")

for row in summary:
    print(
        f"Stage {row['stage']} ({row['intensity']}): "
        f"Samples={row['samples']} | "
        f"A={row['A_mean']:.4f} | "
        f"B={row['B_mean']:.4f} | "
        f"C={row['C_mean']:.4f} | "
        f"R_mean={row['R_mean']:.4f} | "
        f"R_max={row['R_max']:.4f} | "
        f"R_last={row['R_last']:.4f}"
    )

print("\nOutput:")
print(ROOT / "mso_all.csv")
print(ROOT / "mso_summary.csv")
print("\nExtraction completed.")
