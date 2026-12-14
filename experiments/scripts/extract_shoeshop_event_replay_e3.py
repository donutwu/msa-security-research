#!/usr/bin/env python3

import csv
import re
from pathlib import Path
from datetime import datetime

OUT = Path(
    "experiments/results/shoe-shop/eventreplay/E3"
)


def parse_time(s):
    s = s.strip().replace("Z", "+00:00")

    # Kubernetes nanoseconds -> Python microseconds
    s = re.sub(
        r"(\.\d{6})\d+([+-]\d{2}:\d{2})$",
        r"\1\2",
        s
    )

    return datetime.fromisoformat(s)


# Read actual stage boundaries
with (OUT / "stage_timeline.csv").open() as f:
    stages = list(csv.DictReader(f))

periods = []

for s in stages:
    periods.append((
        f"Stage {s['stage']} {s['intensity']}",
        parse_time(s["start_utc"]),
        parse_time(s["end_utc"])
    ))

attack_end = parse_time(
    (OUT / "attack_end.txt").read_text()
)

info = (OUT / "experiment_info.txt").read_text()
match = re.search(r"End UTC:\s*(\S+)", info)

if not match:
    raise SystemExit("ERROR: Experiment end time missing")

experiment_end = parse_time(match.group(1))

periods.append((
    "Post-Attack",
    attack_end,
    experiment_end
))

experiment_start = periods[0][1]


# Parse MSO Event Replay risk logs
pattern = re.compile(
    r"^(\S+).*?"
    r"\[Event Replay\] Project: shoe-shop.*?"
    r"Service:\s*order-service\s*\|"
    r".*?C \(Configuration factor\):\s*([\d.]+)"
    r".*?A \(Anomaly score\):\s*([\d.]+)"
    r".*?B \(Bottleneck score\):\s*([\d.]+)"
    r".*?Final Risk:\s*([\d.]+)"
    r".*?\|\s*(ALERT|NORMAL)"
)

records = []

for path in OUT.glob("*.log"):
    with path.open(errors="replace") as f:
        for line in f:
            m = pattern.search(line)

            if not m:
                continue

            t = parse_time(m.group(1))

            # Exclude E1/E2 historical analyzer logs
            if not (
                experiment_start <= t <= experiment_end
            ):
                continue

            records.append({
                "time": t,
                "C": float(m.group(2)),
                "A": float(m.group(3)),
                "B": float(m.group(4)),
                "R": float(m.group(5)),
                "status": m.group(6)
            })


# Remove duplicate records
records = list({
    (
        r["time"],
        r["A"],
        r["B"],
        r["R"]
    ): r
    for r in records
}.values())

records.sort(key=lambda r: r["time"])

if not records:
    raise SystemExit(
        "ERROR: No E3 Event Replay risk records found"
    )


# Stage summary
summary = []

print("\n=== Shoe-Shop Event Replay E3 ===")
print(
    f"{'Stage':<18} {'Samples':>7} "
    f"{'Max A':>8} {'Max B':>8} "
    f"{'Max R':>8} {'Alerts':>7}"
)

for idx, (name, start, end) in enumerate(periods):

    selected = [
        r for r in records
        if start <= r["time"] < end
        or (
            idx == len(periods) - 1
            and r["time"] == end
        )
    ]

    if not selected:
        print(f"{name:<18} NO DATA")
        continue

    result = {
        "stage": name,
        "samples": len(selected),
        "max_A": max(r["A"] for r in selected),
        "max_B": max(r["B"] for r in selected),
        "max_R": max(r["R"] for r in selected),
        "alerts": sum(
            r["status"] == "ALERT"
            for r in selected
        )
    }

    summary.append(result)

    print(
        f"{name:<18} "
        f"{result['samples']:>7} "
        f"{result['max_A']:>8.4f} "
        f"{result['max_B']:>8.4f} "
        f"{result['max_R']:>8.4f} "
        f"{result['alerts']:>7}"
    )


# Save stage summary
with (OUT / "e3_stage_summary.csv").open(
    "w", newline=""
) as f:

    writer = csv.DictWriter(
        f,
        fieldnames=[
            "stage",
            "samples",
            "max_A",
            "max_B",
            "max_R",
            "alerts"
        ]
    )

    writer.writeheader()
    writer.writerows(summary)


# Save risk timeline
with (OUT / "e3_risk_timeline.csv").open(
    "w", newline=""
) as f:

    writer = csv.writer(f)

    writer.writerow([
        "elapsed_seconds",
        "timestamp_utc",
        "stage",
        "C",
        "A",
        "B",
        "R",
        "status"
    ])

    for r in records:

        elapsed = (
            r["time"] - experiment_start
        ).total_seconds()

        stage_name = "Unknown"

        for idx, (name, start, end) in enumerate(periods):
            if start <= r["time"] < end or (
                idx == len(periods) - 1
                and r["time"] == end
            ):
                stage_name = name
                break

        writer.writerow([
            round(elapsed, 3),
            r["time"].isoformat(),
            stage_name,
            r["C"],
            r["A"],
            r["B"],
            r["R"],
            r["status"]
        ])


print(f"\nTotal E3 risk samples: {len(records)}")
print(f"Saved: {OUT / 'e3_stage_summary.csv'}")
print(f"Saved: {OUT / 'e3_risk_timeline.csv'}")
