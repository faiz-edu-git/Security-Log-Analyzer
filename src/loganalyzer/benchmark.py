"""Benchmark: how long does each stage take on logs of different sizes?

It generates labelled logs with generate_logs.py, then times three stages:
parse (read and validate the file), rules (run_all_rules) and save (SQLite).
Each size is run several times and the fastest and the median time are shown.
The number of alerts is also compared with the number of alert labels, so
a fast run with a wrong result would be noticed.

Run from the repository root:

    python src/loganalyzer/benchmark.py
    python src/loganalyzer/benchmark.py --sizes 1000 10000 --repeats 3
    python src/loganalyzer/benchmark.py --out docs/performance.md

The time depends on the computer, so the results table says which computer
and which Python version was used.
"""

import argparse
import os
import platform
import statistics
import sys
import tempfile
import time

# Lets `python src/loganalyzer/benchmark.py` find the loganalyzer package.
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from loganalyzer.config import load_config  # noqa: E402
from loganalyzer.engine import run_all_rules  # noqa: E402
from loganalyzer.generate_logs import generate, write_files  # noqa: E402
from loganalyzer.parser import parse_file  # noqa: E402
from loganalyzer.storage import init_db, save_alerts, save_events  # noqa: E402


def make_log(size, folder):
    """Write a labelled log of about `size` lines. Returns (log_path, number_of_alert_labels).

    generate() makes `background_events` normal events plus the planted scenarios and
    malformed lines, so the background size is adjusted until the file has about
    `size` lines (within 0.2 percent).
    """
    background = size
    for _ in range(10):
        rows, labels = generate(background_events=max(background, 100))
        difference = size - len(rows)
        if abs(difference) <= max(5, size // 500):
            break
        background += difference
    log_path = os.path.join(folder, f"log_{size}.csv")
    write_files(rows, labels, log_path, os.path.join(folder, f"labels_{size}.csv"))
    return log_path, sum(1 for label in labels if label[1] == "alert")


def time_once(log_path, config, folder):
    """Run the pipeline once and return the time of each stage in seconds."""
    start = time.perf_counter()
    events, errors, stats = parse_file(log_path)
    parsed = time.perf_counter()
    alerts = run_all_rules(events, config)
    ruled = time.perf_counter()
    conn = init_db(os.path.join(folder, "bench.db"))
    save_events(conn, events)
    save_alerts(conn, [alert.to_dict() for alert in alerts])
    conn.close()
    saved = time.perf_counter()
    return {
        "lines": stats["read"],
        "alerts": len(alerts),
        "parse": parsed - start,
        "rules": ruled - parsed,
        "save": saved - ruled,
        "total": saved - start,
    }


def benchmark(sizes, repeats, config):
    """Return one result dictionary per size."""
    results = []
    with tempfile.TemporaryDirectory() as folder:
        for size in sizes:
            log_path, expected_alerts = make_log(size, folder)
            runs = [time_once(log_path, config, folder) for _ in range(repeats)]
            row = {"lines": runs[0]["lines"], "alerts": runs[0]["alerts"],
                   "expected_alerts": expected_alerts}
            for stage in ("parse", "rules", "save", "total"):
                row[stage + "_min"] = min(run[stage] for run in runs)
                row[stage + "_median"] = statistics.median(run[stage] for run in runs)
            row["lines_per_second"] = row["lines"] / row["total_median"]
            results.append(row)
    return results


def format_report(results, repeats):
    """The results as Markdown text."""
    lines = [
        "# Performance",
        "",
        "Time taken by the pipeline on logs of different sizes, made with `generate_logs.py`. "
        "Each size was run %d times. The table shows the median time, and in brackets the fastest "
        "time, in seconds." % repeats,
        "",
        f"Computer: {platform.system()} {platform.release()}, {platform.machine()}. "
        f"Python {platform.python_version()}.",
        "",
        "| Lines | Parse | Rules | Save to SQLite | Total | Lines per second | Alerts (expected) |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in results:
        cells = [f"{r[s + '_median']:.3f} ({r[s + '_min']:.3f})" for s in ("parse", "rules", "save", "total")]
        lines.append(
            f"| {r['lines']:,} | " + " | ".join(cells)
            + f" | {r['lines_per_second']:,.0f} | {r['alerts']} ({r['expected_alerts']}) |"
        )
    lines += [
        "",
        "Parse = read, validate and sort the file. Rules = all five rules and numbering the alerts. "
        "Save = create the SQLite tables and save the events and alerts. "
        "The time to start Python and to print the summary is not included.",
        "",
        "The number of alerts is compared with the number of alert labels of the generated data. "
        "A different number would mean that a fast run gave a wrong result.",
    ]
    mismatches = [r for r in results if r["alerts"] != r["expected_alerts"]]
    if mismatches:
        lines.append("")
        lines.append("**Warning:** the alert count differs from the labels for: "
                     + ", ".join(f"{r['lines']:,} lines" for r in mismatches) + ".")
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description="Time the pipeline on generated logs.")
    parser.add_argument("--sizes", type=int, nargs="+", default=[1000, 10000, 100000],
                        help="log sizes in lines (default: 1000 10000 100000)")
    parser.add_argument("--repeats", type=int, default=5, help="runs per size (default: 5)")
    parser.add_argument("--config", default="config.json")
    parser.add_argument("--out", help="also write the report to this Markdown file")
    args = parser.parse_args(argv)
    if args.repeats < 1 or any(size < 300 for size in args.sizes):
        parser.error("--repeats must be at least 1 and every size at least 300")

    results = benchmark(args.sizes, args.repeats, load_config(args.config))
    report = format_report(results, args.repeats)
    print(report)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(report)
        print(f"Report written to {args.out}")


if __name__ == "__main__":
    main()