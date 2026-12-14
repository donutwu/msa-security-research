#!/usr/bin/env python3

import csv
import pathlib
import re
import sys
from datetime import datetime, timezone

SCENARIO = sys.argv[1] if len(sys.argv) > 1 else ""

if SCENARIO not in ("E1", "E2-1", "E2-2", "E2-3"):
    sys.exit(
        "Usage: python3 experiments/extract_bookinfo_mitm.py "
        "{E1|E2-1|E2-2|E2-3}"
    )

BASE = pathlib.Path(
    "experiments/results/bookinfo/mitm"
) / SCENARIO

STEPS = [1, 5, 10, 15, 25]

NUM = r"([0-9]+(?:\.[0-9]+)?)"

TIME_RE = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}"
    r"(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?"
)

PAT_R = re.compile(
    rf"\[MITM\]\s+Project:\s*bookinfo\s*\|"
    rf"\s*Namespace:\s*default\s*\|"
    rf"\s*Service:\s*productpage\s*\|"
    rf"\s*C \(Configuration factor\):\s*{NUM}\s*\|"
    rf"\s*A \(Anomaly score\):\s*{NUM}\s*\|"
    rf"\s*B \(Bottleneck score\):\s*{NUM}\s*\|"
    rf"\s*Final Risk:\s*{NUM}",
    re.I
)


def parse_time(value):
    match = TIME_RE.search(value)

    if not match:
        raise ValueError(f"Invalid timestamp: {value}")

    text = match.group(0)

    text = re.sub(
        r"\.(\d{6})\d+",
        r".\1",
        text
    )

    if text.endswith("Z"):
        text = text[:-1] + "+00:00"

    dt = datetime.fromisoformat(text)

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)

    return dt


def write_csv(path, rows):
    with path.open("w", newline="") as f:
        writer = csv.writer(f)

        writer.writerow([
            "timestamp",
            "request_count",
            "R", "C", "A", "B"
        ])

        for row in rows:
            writer.writerow([
                row["timestamp"].isoformat(),
                row["request_count"],
                row["R"],
                row["C"],
                row["A"],
                row["B"]
            ])


for count in STEPS:

    folder = BASE / f"{count}req"

    start_file = folder / "start.txt"
    end_file = folder / "end.txt"
    observation_file = folder / "observation_end.txt"

    if not start_file.exists() or not end_file.exists():
        print(f"ERROR: Missing time files in {folder}")
        continue

    start = parse_time(start_file.read_text())

    if observation_file.exists():
        end = parse_time(observation_file.read_text())
    else:
        end = parse_time(end_file.read_text())

    log_files = sorted(
        folder.glob("mso-security-analyzer-*.log")
    )

    if not log_files:
        log_files = [
            p for p in [
                folder / "mso_raw.log",
                BASE / "mso_raw.log"
            ]
            if p.exists()
        ]

    if not log_files:
        print(f"ERROR: No MSO logs for {count} requests")
        continue

    rows = []
    matched_total = 0
    outside_window = 0

    for log_file in log_files:

        with log_file.open(errors="replace") as f:

            for line in f:

                mr = PAT_R.search(line)

                if not mr:
                    continue

                matched_total += 1

                try:
                    timestamp = parse_time(line)
                except ValueError:
                    continue

                if not (start <= timestamp <= end):
                    outside_window += 1
                    continue

                c, a, b, risk = map(
                    float, mr.groups()
                )

                rows.append({
                    "timestamp": timestamp,
                    "request_count": count,
                    "R": risk,
                    "C": c,
                    "A": a,
                    "B": b
                })

    unique = {}

    for row in rows:
        key = (
            row["timestamp"],
            row["R"],
            row["C"],
            row["A"],
            row["B"]
        )

        unique[key] = row

    rows = sorted(
        unique.values(),
        key=lambda row: row["timestamp"]
    )

    selected = rows[-5:]

    write_csv(folder / "mso_all.csv", rows)
    write_csv(folder / "mso.csv", selected)

    print(f"\n===== {SCENARIO}-{count}req =====")
    print(f"Time range: {start.isoformat()} ~ {end.isoformat()}")
    print(f"Matched MITM lines: {matched_total}")
    print(f"Outside time window: {outside_window}")
    print(f"Total samples: {len(rows)}")
    print(f"Selected samples: {len(selected)}")

    for i, row in enumerate(selected, 1):
        print(
            f"{i}/5 | "
            f"R={row['R']:.2f} | "
            f"C={row['C']:.2f} | "
            f"A={row['A']:.4f} | "
            f"B={row['B']:.4f}"
        )

    if len(selected) < 5:
        print("WARNING: Fewer than five valid samples.")

print("\nExtraction completed.")
