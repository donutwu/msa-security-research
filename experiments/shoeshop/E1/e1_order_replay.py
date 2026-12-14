#!/usr/bin/env python3
"""
Shoe-Shop Event Replay E1
Target: POST /api/order

E1-20 / E1-40 / E1-60 / E1-80 / E1-100

Requires Python 3 standard library only.
"""

import argparse
import csv
import datetime as dt
import json
import re
import pathlib
import time
import urllib.error
import urllib.request
import uuid

COUNTS = (20, 40, 60, 80, 100)


def main():
    parser = argparse.ArgumentParser(
        description="Shoe-Shop Event Replay E1"
    )

    parser.add_argument(
        "--count",
        type=int,
        choices=COUNTS,
        required=True
    )

    parser.add_argument(
        "--base-url",
        default="http://192.168.49.2:30081"
    )

    parser.add_argument(
        "--customer-id",
        type=int,
        default=1
    )

    parser.add_argument(
        "--interval",
        type=float,
        default=1.0,
        help="Seconds between request starts"
    )

    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0
    )

    parser.add_argument(
        "--output-dir",
        default="results/shoeshop-e1"
    )

    parser.add_argument(
        "--trace-id",
        required=True,
        help="Existing 32-character Trace ID verified in Jaeger"
    )

    parser.add_argument(
        "--operation-id",
        required=True,
        help="Existing X-Operation-ID used by the captured request"
    )

    parser.add_argument(
        "--order-details",
        required=True,
        help="Exact orderDetails from the captured request"
    )

    parser.add_argument(
        "--execute",
        action="store_true",
        help="Actually send POST requests"
    )

    args = parser.parse_args()

    if args.interval < 0 or args.timeout <= 0:
        parser.error("Invalid interval or timeout")

    if not re.fullmatch(r"[0-9a-fA-F]{32}", args.trace_id):
        parser.error("--trace-id must be 32 hexadecimal characters")

    if int(args.trace_id, 16) == 0:
        parser.error("--trace-id cannot be all zeros")

    if not args.operation_id.strip():
        parser.error("--operation-id cannot be empty")

    # ----------------------------------
    # Experiment identifiers
    # ----------------------------------

    run_id = (
        dt.datetime.now(dt.timezone.utc).strftime(
            "%Y%m%dT%H%M%SZ"
        )
        + "-"
        + uuid.uuid4().hex[:8]
    )

    operation_id = args.operation_id
    trace_id = args.trace_id.lower()
    order_details = args.order_details

    # Same request body throughout this run
    body = {
        "customerId": args.customer_id,
        "orderDetails": order_details
    }

    payload = json.dumps(
        body,
        ensure_ascii=False,
        separators=(",", ":")
    ).encode("utf-8")

    endpoint = (
        args.base_url.rstrip("/") + "/api/order"
    )

    outdir = (
        pathlib.Path(args.output_dir)
        / f"E1-{args.count}-{run_id}"
    )

    headers = {
        "Content-Type": "application/json",
        "X-Operation-ID": operation_id,
        "X-B3-TraceId": trace_id
    }

    config = {
        "experiment": f"E1-{args.count}",
        "run_id": run_id,
        "url": endpoint,
        "count": args.count,
        "interval_seconds": args.interval,
        "timeout_seconds": args.timeout,
        "headers": headers,
        "body": body
    }

    print(
        json.dumps(
            config,
            indent=2,
            ensure_ascii=False
        )
    )

    # ----------------------------------
    # Dry run protection
    # ----------------------------------

    if not args.execute:
        print(
            "\nDRY RUN: No HTTP requests sent."
        )
        print(
            "Add --execute to start experiment."
        )
        return

    # ----------------------------------
    # Prepare output
    # ----------------------------------

    outdir.mkdir(
        parents=True,
        exist_ok=False
    )

    (outdir / "config.json").write_text(
        json.dumps(
            config,
            indent=2,
            ensure_ascii=False
        ),
        encoding="utf-8"
    )

    rows = []

    start_mono = time.monotonic()

    start_utc = (
        dt.datetime.now(
            dt.timezone.utc
        ).isoformat()
    )

    print(
        f"\nStarting E1-{args.count}"
    )

    print(
        f"Output directory: {outdir}"
    )

    # ----------------------------------
    # Replay requests
    # ----------------------------------

    try:
        for i in range(1, args.count + 1):

            planned = (
                start_mono
                + (i - 1) * args.interval
            )

            delay = (
                planned - time.monotonic()
            )

            if delay > 0:
                time.sleep(delay)

            timestamp = (
                dt.datetime.now(
                    dt.timezone.utc
                ).isoformat()
            )

            elapsed = round(
                time.monotonic()
                - start_mono,
                3
            )

            request = urllib.request.Request(
                endpoint,
                data=payload,
                method="POST",
                headers=headers
            )

            t0 = time.monotonic()

            status = None
            response_text = ""
            error = ""

            try:
                with urllib.request.urlopen(
                    request,
                    timeout=args.timeout
                ) as response:

                    status = response.status

                    response_text = (
                        response.read(
                            1024 * 1024
                        ).decode(
                            "utf-8",
                            "replace"
                        )
                    )

            except urllib.error.HTTPError as exc:

                status = exc.code

                response_text = (
                    exc.read(
                        1024 * 1024
                    ).decode(
                        "utf-8",
                        "replace"
                    )
                )

                error = f"HTTP {exc.code}"

            except Exception as exc:

                error = (
                    f"{type(exc).__name__}: {exc}"
                )

            latency_ms = round(
                (
                    time.monotonic() - t0
                ) * 1000,
                2
            )

            order_id = ""
            is_success = ""

            try:
                data = json.loads(
                    response_text
                )

                is_success = data.get(
                    "isSuccess",
                    ""
                )

                order_id = (
                    data.get("data") or {}
                ).get(
                    "id",
                    ""
                )

            except (
                ValueError,
                AttributeError,
                TypeError
            ):
                pass

            row = {
                "sequence": i,
                "timestamp_utc": timestamp,
                "elapsed_s": elapsed,
                "http_status": status or "",
                "is_success": is_success,
                "order_id": order_id,
                "latency_ms": latency_ms,
                "error": error,
                "response_body": response_text
            }

            rows.append(row)

            print(
                f"[{i:>3}/{args.count}] "
                f"HTTP={status or 'ERR'} "
                f"OrderID={order_id} "
                f"Latency={latency_ms}ms "
                f"{error}",
                flush=True
            )

    except KeyboardInterrupt:
        print(
            "\nInterrupted. Saving partial results."
        )

    # ----------------------------------
    # Save experiment results
    # ----------------------------------

    finally:

        csv_path = (
            outdir / "requests.csv"
        )

        fieldnames = [
            "sequence",
            "timestamp_utc",
            "elapsed_s",
            "http_status",
            "is_success",
            "order_id",
            "latency_ms",
            "error",
            "response_body"
        ]

        with csv_path.open(
            "w",
            newline="",
            encoding="utf-8"
        ) as file:

            writer = csv.DictWriter(
                file,
                fieldnames=fieldnames
            )

            writer.writeheader()
            writer.writerows(rows)

        successful = [
            row
            for row in rows
            if (
                row["http_status"] == 200
                and row["is_success"] is True
                and row["order_id"] != ""
            )
        ]

        order_ids = [
            str(row["order_id"])
            for row in successful
        ]

        unique_ids = set(order_ids)

        summary = {
            "experiment": config["experiment"],
            "run_id": run_id,
            "started_at_utc": start_utc,
            "finished_at_utc": (
                dt.datetime.now(
                    dt.timezone.utc
                ).isoformat()
            ),
            "planned_requests": args.count,
            "attempted_requests": len(rows),
            "successful_order_creations": len(
                successful
            ),
            "unique_order_ids": len(
                unique_ids
            ),
            "duplicate_business_operations_beyond_first": max(
                0,
                len(unique_ids) - 1
            ),
            "order_ids": order_ids,
            "note": (
                "Duplicate operations inferred from "
                "identical request body and operation ID "
                "yielding distinct order IDs. "
                "Database durability not tested. "
                "Timed-out requests may still create orders."
            )
        }

        summary_path = (
            outdir / "summary.json"
        )

        summary_path.write_text(
            json.dumps(
                summary,
                indent=2,
                ensure_ascii=False
            ),
            encoding="utf-8"
        )

        print("\n===== E1 SUMMARY =====")

        print(
            json.dumps(
                summary,
                indent=2,
                ensure_ascii=False
            )
        )

        print(
            f"\nSaved: {outdir}"
        )


if __name__ == "__main__":
    main()
