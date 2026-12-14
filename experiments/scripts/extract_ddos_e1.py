#!/usr/bin/env python3

import csv
import re
from datetime import datetime, timezone
from pathlib import Path

BASE = Path("experiments/results/bookinfo/ddos/E1")
LOG = BASE / "mso_raw.log"
STEPS = [50, 100, 200, 300, 500]

# ���� Kubernetes �`�������W�O
TIME_RE = re.compile(
    r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})"
    r"(?:\.(\d+))?"
    r"(Z|[+-]\d{2}:\d{2})?"
)

def parse_time(value):
    match = TIME_RE.search(value)

    if not match:
        raise ValueError(f"Invalid timestamp: {value!r}")

    base, fraction, offset = match.groups()

    # Python datetime ���h�O�d 6 ���L��
    fraction = (fraction or "0")[:6].ljust(6, "0")

    if offset is None or offset == "Z":
        offset = "+00:00"

    normalized = f"{base}.{fraction}{offset}"

    return datetime.fromisoformat(normalized)

# �����U���q��������
windows = {}

for rps in STEPS:
    folder = BASE / f"{rps}rps"

    start = parse_time(
        (folder / "start.txt").read_text()
    )

    end = parse_time(
        (folder / "end.txt").read_text()
    )

    windows[rps] = (start, end)

def get_stage(timestamp):
    for rps, (start, end) in windows.items():
        if start <= timestamp <= end:
            return rps
    return None

NUM = r"([0-9]+(?:\.[0-9]+)?)"

PAT_A = re.compile(
    rf"\[DDoS-A\]\s+default/productpage\s+"
    rf"RPS={NUM}.*?\bA={NUM}"
)

PAT_B = re.compile(
    rf"\[DDoS-B\]\s+Service=productpage,.*?\bB={NUM}"
)

PAT_R = re.compile(
    rf"\[DDoS\].*?"
    rf"Namespace:\s*default\s*\|"
    rf"\s*Service:\s*productpage\s*\|"
    rf"\s*C \(Configuration factor\):\s*{NUM}\s*\|"
    rf"\s*A \(Anomaly score\):\s*{NUM}\s*\|"
    rf"\s*B \(Bottleneck score\):\s*{NUM}\s*\|"
    rf"\s*Final Risk:\s*{NUM}"
)

records = {rps: [] for rps in STEPS}
matched = {"A": 0, "B": 0, "R": 0}

latest_a = None
latest_b = None

timestamp_errors = 0
error_examples = []

with LOG.open(encoding="utf-8", errors="replace") as f:
    for line in f:

        ma = PAT_A.search(line)
        mb = PAT_B.search(line)
        mr = PAT_R.search(line)

        if not (ma or mb or mr):
            continue

        # �q�������M�������W�O
        try:
            timestamp = parse_time(line)
        except ValueError:
            timestamp_errors += 1

            if len(error_examples) < 3:
                error_examples.append(repr(line[:150]))

            continue

        if ma:
            matched["A"] += 1
            latest_a = {
                "timestamp": timestamp,
                "rps": float(ma.group(1)),
                "a": float(ma.group(2))
            }
            continue

        if mb:
            matched["B"] += 1
            latest_b = {
                "timestamp": timestamp,
                "b": float(mb.group(1))
            }
            continue

        if mr:
            matched["R"] += 1

            if latest_a is None or latest_b is None:
                continue

            delta_a = (
                timestamp - latest_a["timestamp"]
            ).total_seconds()

            delta_b = (
                timestamp - latest_b["timestamp"]
            ).total_seconds()

            if not (0 <= delta_a <= 5):
                continue

            if not (0 <= delta_b <= 5):
                continue

            stage = get_stage(timestamp)

            if stage is None:
                continue

            c, a_summary, b_summary, risk = map(
                float, mr.groups()
            )

            records[stage].append({
                "timestamp": timestamp.isoformat(),
                "target_rps": stage,
                "observed_rps": latest_a["rps"],
                "R": risk,
                "C": c,
                "A": latest_a["a"],
                "B": latest_b["b"]
            })

            latest_a = None
            latest_b = None

FIELDS = [
    "timestamp",
    "target_rps",
    "observed_rps",
    "R",
    "C",
    "A",
    "B"
]

print("=" * 60)
print("Bookinfo E1 DDoS Log Extraction")
print("=" * 60)

print("Matched log lines:", matched)
print("Timestamp errors:", timestamp_errors)

if error_examples:
    print("Timestamp error examples:")
    for example in error_examples:
        print(example)

for rps in STEPS:
    folder = BASE / f"{rps}rps"
    rows = records[rps]

    with (folder / "mso_all.csv").open(
        "w", newline="", encoding="utf-8"
    ) as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    selected = rows[-5:]

    with (folder / "mso.csv").open(
        "w", newline="", encoding="utf-8"
    ) as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(selected)

    print(f"\n===== E1-{rps} =====")
    print(f"Total samples: {len(rows)}")
    print(f"Selected samples: {len(selected)}")

    for i, row in enumerate(selected, 1):
        print(
            f"{i}/{len(selected)} | "
            f"RPS={row['observed_rps']:.4f} | "
            f"R={row['R']:.2f} | "
            f"C={row['C']:.2f} | "
            f"A={row['A']:.4f} | "
            f"B={row['B']:.4f}"
        )

print("\nExtraction completed.")
