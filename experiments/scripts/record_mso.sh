
#!/usr/bin/env bash
set -euo pipefail

# Bookinfo DDoS MSO Recorder
SCENARIO="${1:-E1}"
OUT="experiments/results/bookinfo/ddos/${SCENARIO}"

mkdir -p "$OUT"

python3 - "$OUT" <<'PY'
import csv
import datetime as dt
import pathlib
import re
import subprocess
import sys

out = pathlib.Path(sys.argv[1])
steps = [50, 100, 200, 300, 500]
counts = {rps: 0 for rps in steps}

number = r"([0-9]+(?:\.[0-9]+)?)"

pattern_a = re.compile(
    rf"\[DDoS-A\]\s+default/productpage\s+"
    rf"RPS={number}.*?\bA={number}"
)

pattern_b = re.compile(
    rf"\[DDoS-B\]\s+Service=productpage,.*?\bB={number}"
)

pattern_r = re.compile(
    rf"\[DDoS\].*?"
    rf"Namespace:\s*default\s*\|"
    rf"\s*Service:\s*productpage\s*\|"
    rf"\s*C \(Configuration factor\):\s*{number}\s*\|"
    rf"\s*A \(Anomaly score\):\s*{number}\s*\|"
    rf"\s*B \(Bottleneck score\):\s*{number}\s*\|"
    rf"\s*Final Risk:\s*{number}"
)

def parse_time(value):
    return dt.datetime.fromisoformat(
        value.strip().replace("Z", "+00:00")
    )

def get_stage(timestamp):
    for rps in steps:
        folder = out / f"{rps}rps"
        start_file = folder / "start.txt"
        end_file = folder / "end.txt"

        if not start_file.exists():
            continue

        start = parse_time(start_file.read_text())

        if end_file.exists():
            end = parse_time(end_file.read_text())
            if start <= timestamp <= end:
                return rps
        elif timestamp >= start:
            return rps

    return None

command = [
    "kubectl", "logs", "-f",
    "-n", "default",
    "-l", "app=mso-security-analyzer",
    "-c", "analyzer",
    "--max-log-requests=10",
    "--timestamps",
    "--tail=0",
]

process = subprocess.Popen(
    command,
    stdout=subprocess.PIPE,
    stderr=sys.stderr,
    text=True,
    bufsize=1,
)

# ���K�����P���R�g���� A/B �V�b�@�_
pending = None

print("Waiting for Bookinfo DDoS logs...", flush=True)

try:
    with (out / "mso_raw.log").open("w") as raw:
        for line in process.stdout:
            raw.write(line)
            raw.flush()

            parts = line.strip().split(" ", 1)
            if len(parts) != 2:
                continue

            try:
                timestamp = parse_time(parts[0])
            except ValueError:
                continue

            message = parts[1]

            ma = pattern_a.search(message)
            if ma:
                pending = {
                    "rps": float(ma.group(1)),
                    "a": float(ma.group(2)),
                    "b": None,
                    "stage": get_stage(timestamp),
                }
                continue

            mb = pattern_b.search(message)
            if mb and pending is not None:
                pending["b"] = float(mb.group(1))
                continue

            mr = pattern_r.search(message)
            if not mr or pending is None:
                continue

            stage = get_stage(timestamp)

            if (
                stage is None
                or stage != pending["stage"]
                or pending["b"] is None
            ):
                pending = None
                continue

            if counts[stage] >= 5:
                pending = None
                continue

            c, a_summary, b_summary, risk = map(
                float, mr.groups()
            )

            counts[stage] += 1
            folder = out / f"{stage}rps"
            folder.mkdir(parents=True, exist_ok=True)

            csv_path = folder / "mso.csv"
            new_file = not csv_path.exists()

            with csv_path.open("a", newline="") as f:
                writer = csv.writer(f)

                if new_file:
                    writer.writerow([
                        "timestamp",
                        "target_rps",
                        "observed_rps",
                        "R", "C", "A", "B"
                    ])

                writer.writerow([
                    timestamp.isoformat(),
                    stage,
                    pending["rps"],
                    risk,
                    c,
                    pending["a"],
                    pending["b"],
                ])

            print(
                f"[E1-{stage}] "
                f"{counts[stage]}/5 | "
                f"RPS={pending['rps']:.2f} | "
                f"R={risk:.2f} | "
                f"C={c:.2f} | "
                f"A={pending['a']:.4f} | "
                f"B={pending['b']:.4f}",
                flush=True
            )

            pending = None

            if all(counts[rps] >= 5 for rps in steps):
                print("All 25 samples collected.")
                break

finally:
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
PY
