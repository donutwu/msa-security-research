#!/usr/bin/env python3

import csv
import pathlib
import re
import sys
from datetime import datetime

SCENARIO = sys.argv[1] if len(sys.argv) > 1 else ""

if SCENARIO not in ("E1", "E2-1", "E2-2", "E2-3"):
    sys.exit(
        "Usage: python3 extract_shoeshop_ddos.py "
        "{E1|E2-1|E2-2|E2-3}"
    )

BASE = pathlib.Path("experiments/results/shoe-shop/ddos") / SCENARIO

# Shoe-Shop RPS steps
STEPS = [100, 250, 500, 1000, 2000]

NUM = r"([0-9]+(?:\.[0-9]+)?)"

TIME_RE = re.compile(
    r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})"
    r"(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})?"
)

# Shoe-Shop DDoS-A
PAT_A = re.compile(
    rf"\[DDoS-A\]\s+default/product-service\s+RPS={NUM}.*?\bA={NUM}"
)

# Shoe-Shop DDoS-B
PAT_B = re.compile(
    rf"\[DDoS-B\]\s+Service=product-service,.*?\bB={NUM}"
)

# Shoe-Shop Final Risk
PAT_R = re.compile(
    rf"\[DDoS\].*?"
    rf"Namespace:\s*default\s*\|"
    rf"\s*Service:\s*product-service\s*\|"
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
            "target_rps",
            "observed_rps",
            "R", "C", "A", "B"
        ])

        for row in rows:
            writer.writerow([
                row["timestamp"].isoformat(),
                row["target_rps"],
                row["observed_rps"],
                row["R"],
                row["C"],
                row["A"],
                row["B"]
            ])


for target_rps in STEPS:

    folder = BASE / f"{target_rps}rps"

    start_file = folder / "start.txt"
    end_file = folder / "end.txt"

    if not start_file.exists() or not end_file.exists():
        print(f"ERROR: Missing time files in {folder}")
        continue

    start = parse_time(start_file.read_text())
    end = parse_time(end_file.read_text())

    # Prefer Analyzer Pod logs collected during this RPS step
    log_files = sorted(
        folder.glob("mso-security-analyzer-*.log")
    )

    # Fallback to raw logs
    if not log_files:
        log_files = [
            p for p in [
                folder / "mso_raw.log",
                BASE / "mso_raw.log"
            ]
            if p.exists()
        ]

    if not log_files:
        print(f"ERROR: No MSO logs for {target_rps} RPS")
        continue

    rows = []
    pending = None

    # Parse each Pod log independently to avoid cross-Pod matching
    for log_file in log_files:
        pending = None

        with log_file.open(errors="replace") as f:
            for line in f:

                try:
                    timestamp = parse_time(line)
                except ValueError:
                    continue

                if timestamp < start or timestamp > end:
                    continue

                ma = PAT_A.search(line)

                if ma:
                    pending = {
                        "timestamp": timestamp,
                        "observed_rps": float(ma.group(1)),
                        "A": float(ma.group(2)),
                        "B": None
                    }
                    continue

                mb = PAT_B.search(line)

                if mb and pending is not None:
                    elapsed = abs(
                        (timestamp - pending["timestamp"]).total_seconds()
                    )

                    if elapsed <= 5:
                        pending["B"] = float(mb.group(1))

                    continue

                mr = PAT_R.search(line)

                if mr and pending is not None:
                    elapsed = abs(
                        (timestamp - pending["timestamp"]).total_seconds()
                    )

                    if pending["B"] is not None and elapsed <= 5:

                        c, a_summary, b_summary, risk = map(
                            float, mr.groups()
                        )

                        rows.append({
                            "timestamp": timestamp,
                            "target_rps": target_rps,
                            "observed_rps": pending["observed_rps"],
                            "R": risk,
                            "C": c,
                            "A": pending["A"],
                            "B": pending["B"]
                        })

                    pending = None

    # Remove duplicate samples
    unique = {}

    for row in rows:
        key = (
            row["timestamp"],
            row["observed_rps"],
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

    # Same as Bookinfo: select last five valid samples
    selected = rows[-5:]

    write_csv(folder / "mso_all.csv", rows)
    write_csv(folder / "mso.csv", selected)

    print(f"\n===== {SCENARIO}-{target_rps} =====")
    print(f"Total samples: {len(rows)}")
    print(f"Selected samples: {len(selected)}")

    for i, row in enumerate(selected, 1):
        print(
            f"{i}/5 | "
            f"RPS={row['observed_rps']:.4f} | "
            f"R={row['R']:.2f} | "
            f"C={row['C']:.2f} | "
            f"A={row['A']:.4f} | "
            f"B={row['B']:.4f}"
        )

    if len(selected) < 5:
        print("WARNING: Fewer than five valid samples.")

print("\nExtraction completed.")
