#!/usr/bin/env python3

import csv
import pathlib
import re
import sys
from datetime import datetime

SCENARIO = sys.argv[1] if len(sys.argv) > 1 else ""

if SCENARIO not in ("E1", "E2-1", "E2-2", "E2-3"):
    sys.exit("Usage: python3 extract_mitm.py {E1|E2-1|E2-2|E2-3}")

BASE = pathlib.Path("experiments/results/bookinfo/mitm") / SCENARIO
STEPS = [1, 5, 10, 15, 25]

NUM = r"([0-9]+(?:\.[0-9]+)?)"

# ���� Kubernetes �`�������W�O
TIME_RE = re.compile(
    r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})"
    r"(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})?"
)

# �u�^�� Bookinfo productpage �� MitM �������I�K�n
PAT_R = re.compile(
    r"\[MITM\]\s*"
    r"Project:\s*bookinfo\s*\|"
    r"\s*Namespace:\s*default\s*\|"
    r"\s*Service:\s*productpage\s*\|"
    rf"\s*C \(Configuration factor\):\s*{NUM}\s*\|"
    rf"\s*A \(Anomaly score\):\s*{NUM}\s*\|"
    rf"\s*B \(Bottleneck score\):\s*{NUM}\s*\|"
    rf"\s*Final Risk:\s*{NUM}"
)


def parse_time(value):
    match = TIME_RE.search(value)

    if not match:
        raise ValueError(f"Invalid timestamp: {value}")

    base, fraction, offset = match.groups()

    # Kubernetes Log �O 9 ���`���APython ���� 6 ���L��
    fraction = (fraction or "0")[:6].ljust(6, "0")
    offset = "+00:00" if offset in (None, "Z") else offset

    return datetime.fromisoformat(
        f"{base}.{fraction}{offset}"
    )


def write_csv(path, rows):
    with path.open("w", newline="", encoding="utf-8") as f:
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


if not BASE.is_dir():
    sys.exit(f"ERROR: Directory not found: {BASE}")


for request_count in STEPS:

    folder = BASE / f"{request_count}req"

    start_file = folder / "start.txt"

    # �u�������[����������
    end_file = folder / "observation_end.txt"

    if not end_file.exists():
        end_file = folder / "end.txt"

    if not start_file.exists() or not end_file.exists():
        print(f"ERROR: Missing time files in {folder}")
        continue

    try:
        start = parse_time(start_file.read_text())
        end = parse_time(end_file.read_text())
    except ValueError as e:
        print(f"ERROR: {e}")
        continue

    if end < start:
        print(f"ERROR: End precedes start in {folder}")
        continue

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
        print(f"ERROR: No MSO logs for {request_count} requests")
        continue

    rows = []
    missing_timestamps = 0

    for log_file in log_files:

        with log_file.open(
            encoding="utf-8",
            errors="replace"
        ) as f:

            for line in f:

                mr = PAT_R.search(line)

                if not mr:
                    continue

                try:
                    timestamp = parse_time(line)
                except ValueError:
                    missing_timestamps += 1
                    continue

                if not (start <= timestamp <= end):
                    continue

                c, a, b, risk = map(float, mr.groups())

                rows.append({
                    "timestamp": timestamp,
                    "request_count": request_count,
                    "R": risk,
                    "C": c,
                    "A": a,
                    "B": b
                })

    # �h����������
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

    # �P DDoS ���O���P�G��������
    selected = rows[-5:]

    write_csv(folder / "mso_all.csv", rows)
    write_csv(folder / "mso.csv", selected)

    print(f"\n===== {SCENARIO}-{request_count} =====")
    print(f"Total samples: {len(rows)}")
    print(f"Selected samples: {len(selected)}")

    for i, row in enumerate(selected, 1):
        print(
            f"{i}/{len(selected)} | "
            f"Count={row['request_count']} | "
            f"R={row['R']:.2f} | "
            f"C={row['C']:.2f} | "
            f"A={row['A']:.4f} | "
            f"B={row['B']:.4f}"
        )

    if missing_timestamps:
        print(
            f"WARNING: {missing_timestamps} MITM log lines "
            "have no timestamps."
        )

    if len(selected) < 5:
        print("WARNING: Fewer than five valid samples.")

print("\nExtraction completed.")
