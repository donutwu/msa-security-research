#!/usr/bin/env python3
import csv
import re
from pathlib import Path
from datetime import datetime, timezone

OUT = Path("experiments/results/shoe-shop/ddos/E3")
PHASE_FILE = OUT / "phases.csv"

def parse_time(s):
    s = s.strip()
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)

def get_number(text, patterns):
    for pattern in patterns:
        match = re.search(pattern, text, re.I)
        if match:
            return float(match.group(1))
    return None

def parse_record(line):
    # Kubernetes --timestamps output
    match = re.match(r"^(\S+)\s+(.*)$", line)
    if not match:
        return None

    try:
        timestamp = parse_time(match.group(1))
    except ValueError:
        return None

    msg = match.group(2)

    # Only Shoe-Shop product-service DDoS records
    if not re.search(r"DDoS", msg, re.I):
        return None
    if not re.search(r"product-service", msg, re.I):
        return None

    patterns = {
        "A": [
            r"\bA\s*\([^)]*\)\s*[:=]\s*([\d.]+)",
            r"\bA\s*[:=]\s*([\d.]+)"
        ],
        "B": [
            r"\bB\s*\([^)]*\)\s*[:=]\s*([\d.]+)",
            r"\bB\s*[:=]\s*([\d.]+)"
        ],
        "C": [
            r"\bC\s*\([^)]*\)\s*[:=]\s*([\d.]+)",
            r"\bC\s*[:=]\s*([\d.]+)"
        ],
        "R": [
            r"\bFinal\s+Risk\s*[:=]\s*([\d.]+)",
            r"\bRisk\s+Score\s*[:=]\s*([\d.]+)",
            r"\bR\s*[:=]\s*([\d.]+)"
        ]
    }

    values = {
        name: get_number(msg, options)
        for name, options in patterns.items()
    }

    if any(value is None for value in values.values()):
        return None

    status_match = re.search(
        r"\b(ALERT|NORMAL)\b", msg, re.I
    )
    if not status_match:
        return None

    return {
        "timestamp": timestamp,
        **values,
        "status": status_match.group(1).upper()
    }

if not PHASE_FILE.exists():
    raise SystemExit(f"Missing: {PHASE_FILE}")

with PHASE_FILE.open(newline="") as f:
    phases = list(csv.DictReader(f))

if len(phases) != 3:
    raise SystemExit("Expected 3 phases in phases.csv")

windows = []
for idx, p in enumerate(phases, start=1):
    windows.append({
        "name": f"P{idx}",
        "start": parse_time(p["start_utc"]),
        "end": parse_time(p["end_utc"]),
        "target_rps": p["target_rps"]
    })

start_time = windows[0]["start"]
end_time = windows[-1]["end"]

records = {}

for path in sorted(OUT.glob("*/*.log")):
    print(f"Reading: {path}")
    with path.open(errors="replace") as f:
        for line in f:
            record = parse_record(line)
            if record is None:
                continue

            ts = record["timestamp"]
            if not (start_time <= ts <= end_time):
                continue

            key = (
                ts.isoformat(),
                record["A"],
                record["B"],
                record["C"],
                record["R"],
                record["status"]
            )
            records[key] = record

result = []

for record in sorted(
    records.values(),
    key=lambda r: r["timestamp"]
):
    ts = record["timestamp"]

    phase = None
    for idx, window in enumerate(windows):
        is_last = idx == len(windows) - 1
        if window["start"] <= ts < window["end"] or (
            is_last and ts == window["end"]
        ):
            phase = window
            break

    if phase is None:
        continue

    result.append({
        "phase": phase["name"],
        "time_utc": ts.strftime("%H:%M:%S"),
        "timestamp_utc": ts.isoformat(),
        "elapsed_seconds": round(
            (ts - start_time).total_seconds(), 3
        ),
        "target_rps": phase["target_rps"],
        "A": record["A"],
        "B": record["B"],
        "C": record["C"],
        "R": record["R"],
        "status": record["status"]
    })

if not result:
    print("\nNo matching DDoS risk records found.")
    print("Inspect the original analyzer log format:")
    print(
        f"grep -h -i 'ddos' {OUT}/*/*.log "
        "| grep 'product-service' | head -n 10"
    )
    raise SystemExit(1)

output_csv = OUT / "e3_risk_timeline.csv"

with output_csv.open("w", newline="") as f:
    writer = csv.DictWriter(
        f,
        fieldnames=[
            "phase", "time_utc", "timestamp_utc",
            "elapsed_seconds", "target_rps",
            "A", "B", "C", "R", "status"
        ]
    )
    writer.writeheader()
    writer.writerows(result)

print("\n=== Shoe-Shop DDoS E3 Risk Timeline ===")
print(
    f"{'Phase':<7} {'Time UTC':<10} "
    f"{'A':>6} {'B':>6} {'C':>6} "
    f"{'R':>6} {'Status':<8}"
)

for row in result:
    print(
        f"{row['phase']:<7} "
        f"{row['time_utc']:<10} "
        f"{row['A']:>6.2f} "
        f"{row['B']:>6.2f} "
        f"{row['C']:>6.2f} "
        f"{row['R']:>6.2f} "
        f"{row['status']:<8}"
    )

print(f"\nTotal samples: {len(result)}")
print(f"Saved: {output_csv}")
