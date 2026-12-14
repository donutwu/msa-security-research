#!/usr/bin/env python3

import csv
import pathlib
import re
import sys
from datetime import datetime

SCENARIO = sys.argv[1] if len(sys.argv) > 1 else ""

if SCENARIO not in ("E1", "E2-1", "E2-2"):
    sys.exit(
        "Usage: python3 experiments/extract_shoeshop_mitm.py "
        "{E1|E2-1|E2-2}"
    )

BASE = pathlib.Path(
    "experiments/results/shoe-shop/mitm"
) / SCENARIO

STEPS = [1, 5, 10, 15, 25]

# Automatically select the latest RUN_ID directory.
RUN_DIRS = sorted(
    p for p in BASE.iterdir()
    if p.is_dir() and re.fullmatch(r"\d{8}T\d{6}Z", p.name)
) if BASE.exists() else []

if RUN_DIRS:
    BASE = RUN_DIRS[-1]

NUM = r"([0-9]+(?:\.[0-9]+)?)"

TIME_RE = re.compile(
    r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})"
    r"(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})?"
)

PAT_A = re.compile(
    rf"\[MITM-A\]\s+"
    rf"Project=shoe-shop\s+"
    rf"Namespace=default\s+"
    rf"Service=order-service\s+"
    rf".*?Unexpected={NUM}"
    rf".*?\bA={NUM}"
)

PAT_B = re.compile(
    rf"\[MITM-B-EDGE\]\s+"
    rf"Project=shoe-shop\s+"
    rf"Source=default/product-service\s+"
    rf"Destination=default/order-service\s+"
    rf"Duration={NUM}ms"
)

PAT_R = re.compile(
    rf"\[MITM\]\s+"
    rf"Project:\s*shoe-shop\s*\|"
    rf"\s*Namespace:\s*default\s*\|"
    rf"\s*Service:\s*order-service\s*\|"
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

    fraction = (fraction or "0")[:6].ljust(6, "0")
    offset = "+00:00" if offset in (None, "Z") else offset

    return datetime.fromisoformat(
        f"{base}.{fraction}{offset}"
    )


def write_csv(path, rows):
    with path.open("w", newline="") as f:
        writer = csv.writer(f)

        writer.writerow([
            "timestamp",
            "request_count",
            "unexpected_requests",
            "duration_ms",
            "R", "C", "A", "B"
        ])

        for row in rows:
            writer.writerow([
                row["timestamp"].isoformat(),
                row["request_count"],
                row["unexpected_requests"],
                row["duration_ms"],
                row["R"],
                row["C"],
                row["A"],
                row["B"]
            ])


for request_count in STEPS:

    folder = BASE / f"{request_count}req"

    start_file = folder / "start.txt"
    end_file = folder / "end.txt"

    if not start_file.exists() or not end_file.exists():
        print(f"ERROR: Missing time files in {folder}")
        continue

    start = parse_time(start_file.read_text())
    end = parse_time(end_file.read_text())

    # Include the observation period after requests finish.
    observation_file = folder / "observation_end.txt"

    if observation_file.exists():
        observation_end = parse_time(
            observation_file.read_text()
        )
    else:
        observation_end = end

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
        print(
            f"ERROR: No MSO logs for "
            f"{request_count} Requests"
        )
        continue

    rows = []
    pending = None

    # Process each Analyzer Pod log independently.
    for log_file in log_files:

        pending = None

        with log_file.open(errors="replace") as f:
            for line in f:

                try:
                    timestamp = parse_time(line)
                except ValueError:
                    continue

                if timestamp < start or timestamp > observation_end:
                    continue

                # ==================================
                # MITM-A
                # ==================================

                ma = PAT_A.search(line)

                if ma:
                    pending = {
                        "timestamp": timestamp,
                        "unexpected_requests": float(
                            ma.group(1)
                        ),
                        "A": float(ma.group(2)),
                        "duration_ms": None
                    }
                    continue

                # ==================================
                # MITM-B
                # ==================================

                mb = PAT_B.search(line)

                if mb and pending is not None:

                    elapsed = abs(
                        (
                            timestamp -
                            pending["timestamp"]
                        ).total_seconds()
                    )

                    if elapsed <= 5:
                        pending["duration_ms"] = float(
                            mb.group(1)
                        )

                    continue

                # ==================================
                # MITM Final Risk
                # ==================================

                mr = PAT_R.search(line)

                if mr and pending is not None:

                    elapsed = abs(
                        (
                            timestamp -
                            pending["timestamp"]
                        ).total_seconds()
                    )

                    if (
                        pending["duration_ms"] is not None
                        and elapsed <= 5
                    ):

                        c, a_summary, b_summary, risk = map(
                            float, mr.groups()
                        )

                        rows.append({
                            "timestamp": timestamp,
                            "request_count": request_count,
                            "unexpected_requests":
                                pending["unexpected_requests"],
                            "duration_ms":
                                pending["duration_ms"],
                            "R": risk,
                            "C": c,
                            "A": pending["A"],
                            "B": b_summary
                        })

                    pending = None

    # ==========================================
    # Remove duplicate samples
    # ==========================================

    unique = {}

    for row in rows:
        key = (
            row["timestamp"],
            row["unexpected_requests"],
            row["duration_ms"],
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

    # Last five valid samples.
    selected = rows[-5:]

    write_csv(folder / "mso_all.csv", rows)
    write_csv(folder / "mso.csv", selected)

    # ==========================================
    # Display results
    # ==========================================

    print(
        f"\n===== {SCENARIO}-{request_count} ====="
    )

    print(f"Total samples: {len(rows)}")
    print(f"Selected samples: {len(selected)}")

    for i, row in enumerate(selected, 1):
        print(
            f"{i}/{len(selected)} | "
            f"Unexpected={row['unexpected_requests']:.4f} | "
            f"Duration={row['duration_ms']:.4f}ms | "
            f"R={row['R']:.2f} | "
            f"C={row['C']:.2f} | "
            f"A={row['A']:.4f} | "
            f"B={row['B']:.4f}"
        )

    if len(selected) < 5:
        print(
            "WARNING: Fewer than five valid samples."
        )

print("\nExtraction completed.")

