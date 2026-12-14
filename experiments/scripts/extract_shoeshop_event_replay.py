#!/usr/bin/env python3

import csv
import pathlib
import re
import sys
from datetime import datetime, timedelta

SCENARIO = sys.argv[1] if len(sys.argv) > 1 else ""

if SCENARIO not in ("E1", "E2-1", "E2-2", "E2-3"):
    sys.exit(
        "Usage: python3 extract_shoeshop_event_replay.py "
        "{E1|E2-1|E2-2|E2-3}"
    )

BASE = (
    pathlib.Path("experiments/results/shoe-shop/eventreplay")
    / SCENARIO
)

# Shoe-Shop Event Replay request steps
STEPS = [20, 40, 60, 80, 100]



# Post-attack observation window (seconds).
# Set to 0 to match the DDoS template exactly.
POST_OBSERVE_SECONDS = 120

NUM = r"([0-9]+(?:\.[0-9]+)?)"

TIME_RE = re.compile(
    r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})"
    r"(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})?"
)

# Shoe-Shop EventReplay-A
PAT_A = re.compile(
    rf"\[EventReplay-A\]\s+default/order-service\s+"
    rf"window=\S+\s+theta={NUM}\s+"
    rf"expected_retries={NUM}\s+"
    rf"span_count_increase={NUM}\s+"
    rf"A={NUM}"
)

# Shoe-Shop EventReplay-B
PAT_B = re.compile(
    rf"\[EventReplay-B\]\s+default/order-service\s+"
    rf"window=\S+\s+max_capacity={NUM}\s+"
    rf"requests={NUM}\s+B={NUM}"
)

# Shoe-Shop Event Replay Final Risk
PAT_R = re.compile(
    rf"\[Event Replay\].*?"
    rf"Project:\s*shoe-shop\s*\|"
    rf"\s*Namespace:\s*default\s*\|"
    rf"\s*Service:\s*order-service\s*\|"
    rf"\s*C \(Configuration factor\):\s*{NUM}\s*\|"
    rf"\s*A \(Anomaly score\):\s*{NUM}\s*\|"
    rf"\s*B \(Bottleneck score\):\s*{NUM}\s*\|"
    rf"\s*Final Risk:\s*{NUM}\s*\|"
    rf"\s*(NORMAL|ALERT|WARNING|CRITICAL|HIGH|MEDIUM|LOW)"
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
            "target_requests",
            "span_count_increase",
            "observed_requests",
            "R", "C", "A", "B",
            "risk_level"
        ])

        for row in rows:
            writer.writerow([
                row["timestamp"].isoformat(),
                row["target_requests"],
                row["span_count_increase"],
                row["observed_requests"],
                row["R"],
                row["C"],
                row["A"],
                row["B"],
                row["risk_level"]
            ])


for target_requests in STEPS:

    folder = BASE / f"{target_requests}requests"

    start_file = folder / "start.txt"
    end_file = folder / "end.txt"

    if not start_file.exists() or not end_file.exists():
        print(f"ERROR: Missing time files in {folder}")
        continue

    start = parse_time(start_file.read_text())
    end = parse_time(end_file.read_text())

    # Include post-attack observations.
    observation_end = end + timedelta(
        seconds=POST_OBSERVE_SECONDS
    )

    # Read both full Analyzer logs and timeline logs.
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
        print(
            f"ERROR: No MSO logs for "
            f"{target_requests} requests"
        )
        continue

    rows = []

    # Parse each Pod log independently.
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

                ma = PAT_A.search(line)

                if ma:
                    theta, expected, span_count, a = map(
                        float, ma.groups()
                    )

                    pending = {
                        "timestamp": timestamp,
                        "span_count_increase": span_count,
                        "A": a,
                        "B": None,
                        "observed_requests": None
                    }
                    continue

                mb = PAT_B.search(line)

                if mb and pending is not None:
                    elapsed = abs(
                        (
                            timestamp - pending["timestamp"]
                        ).total_seconds()
                    )

                    if elapsed <= 5:
                        capacity, requests, b = map(
                            float, mb.groups()
                        )

                        pending["observed_requests"] = requests
                        pending["B"] = b

                    continue

                mr = PAT_R.search(line)

                if mr and pending is not None:
                    elapsed = abs(
                        (
                            timestamp - pending["timestamp"]
                        ).total_seconds()
                    )

                    if (
                        pending["B"] is not None
                        and elapsed <= 5
                    ):
                        c, a_summary, b_summary, risk = map(
                            float, mr.groups()[:4]
                        )

                        level = mr.group(5)

                        rows.append({
                            "timestamp": timestamp,
                            "target_requests": target_requests,
                            "span_count_increase": (
                                pending["span_count_increase"]
                            ),
                            "observed_requests": (
                                pending["observed_requests"]
                            ),
                            "R": risk,
                            "C": c,
                            "A": pending["A"],
                            "B": pending["B"],
                            "risk_level": level
                        })

                    pending = None

    # Remove duplicate samples from full and timeline logs.
    unique = {}

    for row in rows:
        key = (
            row["timestamp"],
            row["span_count_increase"],
            row["observed_requests"],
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

    # Same as DDoS: select last five valid samples.
    selected = rows[-5:]

    write_csv(folder / "mso_all.csv", rows)
    write_csv(folder / "mso.csv", selected)

    print(
        f"\n===== {SCENARIO}-{target_requests} ====="
    )
    print(f"Total samples: {len(rows)}")
    print(f"Selected samples: {len(selected)}")

    for i, row in enumerate(selected, 1):
        print(
            f"{i}/5 | "
            f"Span={row['span_count_increase']:.2f} | "
            f"Requests={row['observed_requests']:.2f} | "
            f"R={row['R']:.2f} | "
            f"C={row['C']:.2f} | "
            f"A={row['A']:.4f} | "
            f"B={row['B']:.4f} | "
            f"{row['risk_level']}"
        )

    if len(selected) < 5:
        print("WARNING: Fewer than five valid samples.")

print("\nExtraction completed.")
