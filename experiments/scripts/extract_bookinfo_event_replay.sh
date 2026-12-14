#!/usr/bin/env bash
set -euo pipefail

SCENARIO="${1:-}"

case "$SCENARIO" in
  E1|E2-1|E2-2|E2-3) ;;
  *)
    echo "Usage: $0 {E1|E2-1|E2-2|E2-3}"
    exit 1
    ;;
esac

BASE="experiments/results/bookinfo/event-replay/${SCENARIO}"

if [[ ! -d "$BASE" ]]; then
  echo "ERROR: Experiment directory not found: $BASE"
  exit 1
fi

command -v python3 >/dev/null

python3 - "$BASE" "$SCENARIO" <<'PY'
import csv
import re
import sys
from pathlib import Path
from datetime import datetime, timezone

base = Path(sys.argv[1])
scenario = sys.argv[2]

steps = [20, 40, 60, 80, 100]

summary_file = base / "event_replay_summary.csv"
timeseries_file = base / "event_replay_timeseries.csv"
http_file = base / "event_replay_http.csv"
last5_file = base / "event_replay_last5.csv"

# ==========================================
# Helpers
# ==========================================

def parse_time(value):
    value = value.strip()

    if not value:
        return None

    # Normalize Kubernetes nanosecond timestamps.
    value = re.sub(
        r"(\.\d{6})\d+(?=Z|[+-]\d{2}:\d{2}$)",
        r"\1",
        value
    )

    try:
        return datetime.fromisoformat(
            value.replace("Z", "+00:00")
        )
    except ValueError:
        return None


def read_time(path):
    if not path.exists():
        return None
    return parse_time(path.read_text().strip())


def fmt(value, digits=4):
    if value is None:
        return ""
    if isinstance(value, float):
        return f"{value:.{digits}f}"
    return str(value)


def seconds_after(timestamp, start):
    if timestamp is None or start is None:
        return None
    return (timestamp - start).total_seconds()


def read_http_results(path):
    result = {
        "success": 0,
        "failed": 0,
        "total": 0
    }

    if not path.exists():
        return result

    content = path.read_text(
        encoding="utf-8",
        errors="replace"
    )

    summary = re.search(
        r"SUMMARY\s+total=(\d+)\s+"
        r"success=(\d+)\s+failed=(\d+)",
        content
    )

    if summary:
        result["total"] = int(summary.group(1))
        result["success"] = int(summary.group(2))
        result["failed"] = int(summary.group(3))
        return result

    for line in content.splitlines():
        match = re.search(
            r"^\d+/\d+:\s+HTTP\s+(\d+)",
            line
        )
        if match:
            status = int(match.group(1))
            result["total"] += 1

            if 200 <= status < 300:
                result["success"] += 1
            else:
                result["failed"] += 1

        elif re.search(
            r"^\d+/\d+:\s+ERROR",
            line
        ):
            result["total"] += 1
            result["failed"] += 1

    return result


# ==========================================
# Event Replay Log Patterns
# ==========================================

A_PATTERN = re.compile(
    r"\[EventReplay-A\]\s+default/details\b"
    r".*?span_count_increase=([0-9.eE+-]+)"
    r".*?\bA=([0-9.eE+-]+)"
)

B_PATTERN = re.compile(
    r"\[EventReplay-B\]\s+default/details\b"
    r".*?requests=([0-9.eE+-]+)"
    r".*?\bB=([0-9.eE+-]+)"
)

R_PATTERN = re.compile(
    r"\[Event Replay\].*?Namespace:\s*default\s*\|"
    r"\s*Service:\s*details\s*\|"
    r"\s*C \(Configuration factor\):\s*([0-9.eE+-]+)\s*\|"
    r"\s*A \(Anomaly score\):\s*([0-9.eE+-]+)\s*\|"
    r"\s*B \(Bottleneck score\):\s*([0-9.eE+-]+)\s*\|"
    r"\s*Final Risk:\s*([0-9.eE+-]+)"
)

LOG_TIMESTAMP = re.compile(
    r"^(\S+)\s+(.*)$"
)


def parse_analyzer_logs(directory, start, capture_end):
    """
    Pair A/B/R records from the same Analyzer log.
    A new cycle starts at each EventReplay-A record.
    B and R must occur within five seconds of A.
    """

    all_records = []

    # �u���������� Analyzer Log�]A�BB�BC�BR�^
    log_files = sorted(
        path for path in directory.glob("*.log")
        if not path.name.endswith(".event_replay.log")
    )

    # ���� Log ���s�b���~�����M�� Log
    if not log_files:
        log_files = sorted(
            directory.glob("*.event_replay.log")
        )

    for log_file in log_files:
        records = []
        current = None

        with log_file.open(
            encoding="utf-8",
            errors="replace"
        ) as f:

            for line in f:
                match = LOG_TIMESTAMP.match(line.strip())

                if not match:
                    continue

                timestamp = parse_time(match.group(1))
                message = match.group(2)

                if timestamp is None:
                    continue

                if start and timestamp < start:
                    continue

                if capture_end and timestamp > capture_end:
                    continue

                a_match = A_PATTERN.search(message)
                b_match = B_PATTERN.search(message)
                r_match = R_PATTERN.search(message)

                if a_match:
                    if current is not None:
                        records.append(current)

                    current = {
                        "timestamp": timestamp,
                        "pod": log_file.stem,
                        "span_count": float(a_match.group(1)),
                        "A": float(a_match.group(2)),
                        "requests": None,
                        "B": None,
                        "C": None,
                        "R": None
                    }

                elif b_match:
                    if current is None:
                        continue

                    difference = (
                        timestamp - current["timestamp"]
                    ).total_seconds()

                    if 0 <= difference <= 5:
                        current["requests"] = float(
                            b_match.group(1)
                        )
                        current["B"] = float(
                            b_match.group(2)
                        )

                elif r_match:
                    if current is None or current["B"] is None:
                        continue

                    difference = (
                        timestamp - current["timestamp"]
                    ).total_seconds()

                    c, summary_a, summary_b, risk = map(
                        float, r_match.groups()
                    )

                    # Analyzer summary values are rounded.
                    if (
                        0 <= difference <= 5
                        and abs(current["A"] - summary_a) <= 0.011
                        and abs(current["B"] - summary_b) <= 0.011
                    ):
                        current["C"] = c
                        current["R"] = risk

        if current is not None:
            records.append(current)

        all_records.extend(records)

    all_records.sort(
        key=lambda row: row["timestamp"]
    )

    return all_records


# ==========================================
# CSV Headers
# ==========================================

summary_headers = [
    "scenario",
    "requests_target",
    "requests_sent",
    "http_success",
    "http_failed",
    "http_success_rate",
    "start_utc",
    "end_utc",
    "duration_seconds",
    "max_span_count",
    "max_requests_1m",
    "max_A",
    "max_B",
    "first_A_seconds",
    "first_B_seconds",
    "max_same_cycle_weighted_AB",
    "C",
    "R",
    "analyzer_samples"
]

timeseries_headers = [
    "scenario",
    "requests_target",
    "timestamp_utc",
    "seconds_from_start",
    "pod",
    "span_count_increase",
    "requests_1m",
    "A",
    "B",
    "weighted_AB",
    "C",
    "R"
]

http_headers = [
    "scenario",
    "requests_target",
    "requests_sent",
    "http_success",
    "http_failed",
    "http_success_rate",
    "attack_exit_code"
]

summary_rows = []
timeseries_rows = []
last5_rows = []
http_rows = []

# ==========================================
# Process E1-20 ... E1-100
# ==========================================

for n in steps:
    directory = base / f"{n}requests"

    if not directory.exists():
        print(f"WARNING: Missing directory: {directory}")
        continue

    start = read_time(directory / "start.txt")
    end = read_time(directory / "end.txt")
    capture_end = read_time(
        directory / "log_capture_time.txt"
    )

    if start is None or end is None:
        print(f"WARNING: Missing start/end time for {scenario}-{n}")
        continue

    if capture_end is None:
        print(f"WARNING: Missing log capture time for {scenario}-{n}")
        continue

    http = read_http_results(directory / "replay.txt")

    exit_code_path = directory / "attack_exit_code.txt"

    exit_code = (
        exit_code_path.read_text().strip()
        if exit_code_path.exists()
        else ""
    )

    success_rate = (
        100 * http["success"] / http["total"]
        if http["total"] > 0
        else None
    )

    duration = (end - start).total_seconds()

    records = parse_analyzer_logs(
        directory,
        start,
        capture_end
    )

    # --------------------------------------
    # Timeseries
    # --------------------------------------

    for record in records:
        a = record["A"]
        b = record["B"]

        weighted_ab = (
            0.7 * a + 0.3 * b
            if a is not None and b is not None
            else None
        )

        timeseries_rows.append({
            "scenario": scenario,
            "requests_target": n,
            "timestamp_utc": record["timestamp"].isoformat(),
            "seconds_from_start": fmt(
                seconds_after(record["timestamp"], start), 3
            ),
            "pod": record["pod"],
            "span_count_increase": fmt(
                record["span_count"], 4
            ),
            "requests_1m": fmt(
                record["requests"], 4
            ),
            "A": fmt(a),
            "B": fmt(b),
            "weighted_AB": fmt(weighted_ab),
            "C": fmt(record["C"], 2),
            "R": fmt(record["R"], 2)
        })

    # --------------------------------------
    # Last 5 Analyzer samples
    # --------------------------------------

    last5 = records[-5:]

    print(f"  --- {scenario}-{n}: Last {len(last5)} samples ---")
    print(
        "  Timestamp (UTC)                 "
        "A       B       C       R"
    )

    for record in last5:
        weighted_ab = (
            0.7 * record["A"] + 0.3 * record["B"]
            if record["B"] is not None
            else None
        )

        last5_rows.append({
            "scenario": scenario,
            "requests_target": n,
            "timestamp_utc": record["timestamp"].isoformat(),
            "seconds_from_start": fmt(
                seconds_after(record["timestamp"], start), 3
            ),
            "pod": record["pod"],
            "span_count_increase": fmt(
                record["span_count"], 4
            ),
            "requests_1m": fmt(record["requests"], 4),
            "A": fmt(record["A"]),
            "B": fmt(record["B"]),
            "weighted_AB": fmt(weighted_ab),
            "C": fmt(record["C"], 2),
            "R": fmt(record["R"], 2)
        })

        print(
            f"  {record['timestamp'].strftime('%Y-%m-%d %H:%M:%S')}  "
            f"{fmt(record['A']):>6}  "
            f"{fmt(record['B']):>6}  "
            f"{fmt(record['C'], 2):>6}  "
            f"{fmt(record['R'], 2):>6}"
        )

    # --------------------------------------
    # Summary statistics
    # --------------------------------------

    span_values = [
        r["span_count"] for r in records
        if r["span_count"] is not None
    ]

    request_values = [
        r["requests"] for r in records
        if r["requests"] is not None
    ]

    a_values = [
        r["A"] for r in records
        if r["A"] is not None
    ]

    b_values = [
        r["B"] for r in records
        if r["B"] is not None
    ]

    first_a = next(
        (
            r["timestamp"] for r in records
            if r["A"] is not None and r["A"] > 0
        ),
        None
    )

    first_b = next(
        (
            r["timestamp"] for r in records
            if r["B"] is not None and r["B"] > 0
        ),
        None
    )

    weighted_values = [
        0.7 * r["A"] + 0.3 * r["B"]
        for r in records
        if r["A"] is not None and r["B"] is not None
    ]

    risk_records = [
        r for r in records if r["R"] is not None
    ]

    max_risk_record = (
        max(risk_records, key=lambda r: r["R"])
        if risk_records else None
    )

    summary_rows.append({
        "scenario": scenario,
        "requests_target": n,
        "requests_sent": http["total"],
        "http_success": http["success"],
        "http_failed": http["failed"],
        "http_success_rate": fmt(success_rate, 2),
        "start_utc": start.isoformat(),
        "end_utc": end.isoformat(),
        "duration_seconds": fmt(duration, 2),
        "max_span_count": fmt(
            max(span_values) if span_values else None
        ),
        "max_requests_1m": fmt(
            max(request_values) if request_values else None
        ),
        "max_A": fmt(
            max(a_values) if a_values else None
        ),
        "max_B": fmt(
            max(b_values) if b_values else None
        ),
        "first_A_seconds": fmt(
            seconds_after(first_a, start), 3
        ),
        "first_B_seconds": fmt(
            seconds_after(first_b, start), 3
        ),
        "max_same_cycle_weighted_AB": fmt(
            max(weighted_values) if weighted_values else None
        ),
        "C": (
            fmt(max_risk_record["C"], 2)
            if max_risk_record else ""
        ),
        "R": (
            fmt(max_risk_record["R"], 2)
            if max_risk_record else ""
        ),
        "analyzer_samples": len(records)
    })

    http_rows.append({
        "scenario": scenario,
        "requests_target": n,
        "requests_sent": http["total"],
        "http_success": http["success"],
        "http_failed": http["failed"],
        "http_success_rate": fmt(success_rate, 2),
        "attack_exit_code": exit_code
    })

    print(
        f"{scenario}-{n}: "
        f"HTTP={http['success']}/{http['total']}, "
        f"max_A={fmt(max(a_values) if a_values else None)}, "
        f"max_B={fmt(max(b_values) if b_values else None)}, "
        f"samples={len(records)}, "
        f"risk_samples={len(risk_records)}, "
        f"max_R={fmt(max_risk_record['R'], 2) if max_risk_record else 'N/A'}"
    )


# ==========================================
# Write CSV Files
# ==========================================

def write_csv(path, headers, rows):
    with path.open(
        "w",
        newline="",
        encoding="utf-8"
    ) as f:
        writer = csv.DictWriter(
            f,
            fieldnames=headers
        )
        writer.writeheader()
        writer.writerows(rows)


write_csv(summary_file, summary_headers, summary_rows)
write_csv(timeseries_file, timeseries_headers, timeseries_rows)
write_csv(http_file, http_headers, http_rows)
write_csv(last5_file, timeseries_headers, last5_rows)

print()
print("==================================")
print("Event Replay Extract Completed")
print("==================================")
print(f"Summary: {summary_file}")
print(f"Timeseries: {timeseries_file}")
print(f"HTTP: {http_file}")
print(f"Last 5: {last5_file}")
print()
print(
    "Note: weighted_AB = 0.7*A + 0.3*B. "
    "C and R are parsed from matching Analyzer summary logs; "
    "summary R is maximum observed risk."
)
PY
