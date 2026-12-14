#!/usr/bin/env bash
set -euo pipefail

ROOT="experiments/results/bookinfo/event-replay/E3"

python3 - "$ROOT" <<'PY'
import csv
import glob
import os
import re
import sys
from datetime import datetime, timezone, timedelta

root = sys.argv[1]
timeline_path = os.path.join(root, "stage_timeline.csv")

if not os.path.isfile(timeline_path):
    sys.exit("ERROR: Missing stage_timeline.csv")

POST_OBSERVE = 120

def parse_time(value):
    value = value.strip()
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    return datetime.fromisoformat(value).astimezone(timezone.utc)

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
# 1. Load stage timeline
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
            "end": parse_time(row["end_utc"]),
        })

stages.sort(key=lambda x: x["stage"])

if not stages:
    sys.exit("ERROR: No stages found")

start_time = stages[0]["start"]
attack_end = stages[-1]["end"]
observation_end = attack_end + timedelta(seconds=POST_OBSERVE)

def get_stage(ts):
    for s in stages:
        if s["start"] <= ts < s["end"]:
            return f"stage{s['stage']}"
    return "post_observe"

# ==========================================
# 2. Parse Analyzer Final Risk
# ==========================================

log_files = sorted(glob.glob(os.path.join(root, "*.log")))

# Exclude pre-filtered logs to avoid duplicates.
log_files = [
    p for p in log_files
    if not p.endswith(".event_replay.log")
]

if not log_files:
    sys.exit("ERROR: No Analyzer .log files found")

pattern = re.compile(
    r"\[Event Replay\]"
    r".*?Project:\s*bookinfo\s*\|"
    r"\s*Namespace:\s*default\s*\|"
    r"\s*Service:\s*details\s*\|"
    r"\s*C \(Configuration factor\):\s*([0-9.]+)"
    r"\s*\|\s*A \(Anomaly score\):\s*([0-9.]+)"
    r"\s*\|\s*B \(Bottleneck score\):\s*([0-9.]+)"
    r"\s*\|\s*Final Risk:\s*([0-9.]+)"
    r"\s*\|\s*(NORMAL|ALERT)",
    re.IGNORECASE
)

samples = []
seen = set()

for path in log_files:
    pod = os.path.basename(path)
    print("Reading:", pod)

    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            if "[Event Replay]" not in line:
                continue

            match = pattern.search(line)
            if not match:
                continue

            try:
                ts = parse_time(line.split(maxsplit=1)[0])
            except (ValueError, IndexError):
                continue

            if not start_time <= ts <= observation_end:
                continue

            c, a, b, r = map(float, match.group(1, 2, 3, 4))
            status = match.group(5).upper()

            key = (pod, ts, c, a, b, r, status)
            if key in seen:
                continue
            seen.add(key)

            samples.append({
                "timestamp_utc": ts.isoformat(),
                "elapsed_seconds": round(
                    (ts - start_time).total_seconds(), 3
                ),
                "stage": get_stage(ts),
                "A": fmt(a),
                "B": fmt(b),
                "C": fmt(c),
                "R_observed": fmt(r),
                "status": status,
                "analyzer_pod": pod
            })

samples.sort(key=lambda x: x["timestamp_utc"])

if not samples:
    sys.exit(
        "ERROR: No Event Replay Final Risk records "
        "for default/details in experiment window"
    )

# ==========================================
# 3. Save time series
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
# 4. Stage summary
# ==========================================

summary = []

for s in stages:
    label = f"stage{s['stage']}"
    subset = [x for x in samples if x["stage"] == label]

    risks = [float(x["R_observed"]) for x in subset]

    summary.append({
        "stage": label,
        "intensity": s["intensity"],
        "requests": s["requests"],
        "interval_seconds": s["interval"],
        "samples": len(subset),
        "max_R_observed": fmt(max(risks)) if risks else "",
        "avg_R_observed": fmt(sum(risks)/len(risks)) if risks else "",
        "last_R_observed": fmt(risks[-1]) if risks else "",
        "alert_samples": sum(x["status"] == "ALERT" for x in subset)
    })

post = [x for x in samples if x["stage"] == "post_observe"]
risks = [float(x["R_observed"]) for x in post]

summary.append({
    "stage": "post_observe",
    "intensity": "NONE",
    "requests": 0,
    "interval_seconds": "",
    "samples": len(post),
    "max_R_observed": fmt(max(risks)) if risks else "",
    "avg_R_observed": fmt(sum(risks)/len(risks)) if risks else "",
    "last_R_observed": fmt(risks[-1]) if risks else "",
    "alert_samples": sum(x["status"] == "ALERT" for x in post)
})

save_csv(
    "e3_stage_summary.csv",
    [
        "stage",
        "intensity",
        "requests",
        "interval_seconds",
        "samples",
        "max_R_observed",
        "avg_R_observed",
        "last_R_observed",
        "alert_samples"
    ],
    summary
)

# ==========================================
# 5. Print results
# ==========================================

print("\n========== BOOKINFO EVENT REPLAY E3 ==========")

for row in summary:
    print(
        f"{row['stage']:13s} "
        f"requests={row['requests']:3d} "
        f"samples={row['samples']:2d} "
        f"max_R={row['max_R_observed'] or 'N/A'} "
        f"avg_R={row['avg_R_observed'] or 'N/A'} "
        f"last_R={row['last_R_observed'] or 'N/A'} "
        f"alerts={row['alert_samples']}"
    )

print()
print("R source: ANALYZER FINAL RISK (OBSERVED)")
print("No risk recalculation performed.")
PY
