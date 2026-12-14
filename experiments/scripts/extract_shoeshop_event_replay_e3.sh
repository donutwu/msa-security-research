#!/usr/bin/env bash
set -euo pipefail

ROOT="experiments/results/shoe-shop/eventreplay/E3"
POST_OBSERVE=120

python3 - "$ROOT" "$POST_OBSERVE" <<'PY'
import csv
import glob
import os
import re
import sys
from datetime import datetime, timezone, timedelta

root = sys.argv[1]
post_observe = int(sys.argv[2])

timeline_path = os.path.join(root, "stage_timeline.csv")

if not os.path.isfile(timeline_path):
    sys.exit("ERROR: Missing stage_timeline.csv")


def parse_time(value):
    value = value.strip()

    match = re.match(
        r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})"
        r"(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})?$",
        value
    )

    if not match:
        raise ValueError(f"Invalid timestamp: {value}")

    base, fraction, tz = match.groups()
    fraction = (fraction or "")[:6].ljust(6, "0")
    tz = "+00:00" if tz in (None, "Z") else tz

    return datetime.fromisoformat(
        f"{base}.{fraction}{tz}"
    ).astimezone(timezone.utc)


def save_csv(filename, fields, rows):
    path = os.path.join(root, filename)

    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)

    print("Saved:", path)


def fmt(value):
    return f"{value:.4f}"


# ==========================================
# 1. Load E3 stage timeline
# ==========================================

stages = []

with open(timeline_path, newline="", encoding="utf-8") as f:
    for row in csv.DictReader(f):
        stages.append({
            "stage": int(row["stage"]),
            "intensity": row["intensity"],
            "requests": int(row["requests"]),
            "interval": row["interval_seconds"],
            "start": parse_time(row["start_utc"]),
            "end": parse_time(row["end_utc"])
        })

stages.sort(key=lambda x: x["stage"])

if not stages:
    sys.exit("ERROR: No stage records found")

start_time = stages[0]["start"]
attack_end = stages[-1]["end"]
observation_end = attack_end + timedelta(seconds=post_observe)

attack_duration = (attack_end - start_time).total_seconds()
total_duration = (observation_end - start_time).total_seconds()

print()
print("========== E3 TIME WINDOW ==========")
print("Start:", start_time.isoformat())
print("Attack end:", attack_end.isoformat())
print("Observation end:", observation_end.isoformat())
print("Attack duration:", round(attack_duration, 3), "seconds")
print("Total duration:", round(total_duration, 3), "seconds")


def get_stage(ts):
    for s in stages:
        if s["start"] <= ts < s["end"]:
            return f"stage{s['stage']}"

    return "post_observe"


# ==========================================
# 2. Find Analyzer logs
# ==========================================

log_files = sorted(glob.glob(os.path.join(root, "*.log")))

log_files = [
    p for p in log_files
    if not p.endswith(".event_replay.log")
]

if not log_files:
    sys.exit("ERROR: No Analyzer logs found in E3 directory")

print()
print("Analyzer logs:", len(log_files))

# Match Event Replay summary for default/order-service.
# Project is not hardcoded because it may vary in Analyzer logs.

summary_pattern = re.compile(
    r"\[Event Replay\].*?"
    r"Project:\s*([^|]+)\|"
    r"\s*Namespace:\s*default\s*\|"
    r"\s*Service:\s*(order-service|order)\s*\|",
    re.IGNORECASE
)

number = r"([-+]?(?:\d+(?:\.\d*)?|\.\d+))"

c_pattern = re.compile(
    r"C \(Configuration factor\):\s*" + number,
    re.IGNORECASE
)

a_pattern = re.compile(
    r"A \(Anomaly score\):\s*" + number,
    re.IGNORECASE
)

b_pattern = re.compile(
    r"B \(Bottleneck score\):\s*" + number,
    re.IGNORECASE
)

r_pattern = re.compile(
    r"Final Risk:\s*" + number,
    re.IGNORECASE
)

status_pattern = re.compile(
    r"Final Risk:\s*" + number +
    r"\s*\|\s*([A-Za-z_]+)",
    re.IGNORECASE
)

samples = []
seen = set()

total_summary_lines = 0
matched_service_lines = 0
matched_window_lines = 0
parse_errors = 0
projects_seen = set()

for path in log_files:
    pod = os.path.basename(path)
    print("Reading:", pod)

    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            if "[Event Replay]" not in line:
                continue

            if "Final Risk:" not in line:
                continue

            total_summary_lines += 1

            match = summary_pattern.search(line)

            if not match:
                continue

            matched_service_lines += 1
            projects_seen.add(match.group(1).strip())

            try:
                ts = parse_time(line.split(maxsplit=1)[0])
            except (ValueError, IndexError):
                parse_errors += 1
                continue

            if not start_time <= ts <= observation_end:
                continue

            matched_window_lines += 1

            c_match = c_pattern.search(line)
            a_match = a_pattern.search(line)
            b_match = b_pattern.search(line)
            r_match = r_pattern.search(line)
            status_match = status_pattern.search(line)

            if not all([c_match, a_match, b_match, r_match]):
                parse_errors += 1
                continue

            c = float(c_match.group(1))
            a = float(a_match.group(1))
            b = float(b_match.group(1))
            r = float(r_match.group(1))

            status = (
                status_match.group(2).upper()
                if status_match else "UNKNOWN"
            )

            key = (ts, c, a, b, r, status)

            if key in seen:
                continue

            seen.add(key)

            elapsed = (ts - start_time).total_seconds()

            samples.append({
                "timestamp_utc": ts.isoformat(),
                "elapsed_seconds": f"{elapsed:.3f}",
                "stage": get_stage(ts),
                "A": fmt(a),
                "B": fmt(b),
                "C": fmt(c),
                "R_observed": fmt(r),
                "status": status,
                "analyzer_pod": pod
            })

samples.sort(key=lambda x: float(x["elapsed_seconds"]))

print()
print("Total Event Replay summaries:", total_summary_lines)
print("Shoe-Shop order-service summaries:", matched_service_lines)
print("Projects matched:", ", ".join(sorted(projects_seen)))
print("Within E3 time window:", matched_window_lines)
print("Parse errors:", parse_errors)
print("Valid samples:", len(samples))

if not samples:
    sys.exit("ERROR: No valid Final Risk records found.")


# ==========================================
# 3. Save complete time series
# ==========================================

save_csv(
    "e3_timeseries.csv",
    [
        "timestamp_utc",
        "elapsed_seconds",
        "stage",
        "A",
        "B",
        "C",
        "R_observed",
        "status",
        "analyzer_pod"
    ],
    samples
)


# ==========================================
# 4. Extract R changes during attack
# ==========================================

risk_series = []

for row in samples:
    elapsed = float(row["elapsed_seconds"])

    if 0 <= elapsed <= attack_duration:
        risk_series.append({
            "elapsed_seconds": row["elapsed_seconds"],
            "stage": row["stage"],
            "R_observed": row["R_observed"],
            "status": row["status"]
        })

save_csv(
    "e3_risk_attack.csv",
    [
        "elapsed_seconds",
        "stage",
        "R_observed",
        "status"
    ],
    risk_series
)


# ==========================================
# 5. Print R over time
# ==========================================

print()
print("========== SHOE-SHOP E3 RISK OVER TIME ==========")
print("Elapsed(s) | Stage  | R      | Status")
print("-" * 48)

for row in risk_series:
    print(
        f"{float(row['elapsed_seconds']):10.3f} | "
        f"{row['stage']:6s} | "
        f"{float(row['R_observed']):.4f} | "
        f"{row['status']}"
    )

print()
print("Attack samples:", len(risk_series))
print("All samples including post observation:", len(samples))
print("R source: MSO ANALYZER FINAL RISK")
print("R is observed, not recalculated.")
PY
