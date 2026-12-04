#!/usr/bin/env python3
"""Reads a soak's output folder (samples.csv, driver.log, wasp.log), writes
summary.md, and exits non-zero on growth, an error line, a driver failure or
an unclean stop.

Growth is judged after a warm-up: the median of the samples in minutes 10
to 30 against the median of the last 30 minutes. A process's own memory
(RssAnon) may grow by at most 10% and 8 MiB together; open files and
threads by at most 8. Mapped file pages (RssFile), shared memory and the
total are shown but not judged.

    soak-check.py <output folder> <driver exit code> <stop exit code>
"""
import csv
import re
import statistics
import sys
from pathlib import Path


def median(rows, key):
    return statistics.median(int(r[key]) for r in rows) if rows else 0


def main():
    out = Path(sys.argv[1])
    driver_code, stop_code = int(sys.argv[2]), int(sys.argv[3])
    problems = []
    rows = list(csv.DictReader(open(out / "samples.csv")))
    rows = [r for r in rows if r["wasp_rss_kb"] not in ("", "0")]
    end = int(rows[-1]["seconds"]) if rows else 0
    early = [r for r in rows if 600 <= int(r["seconds"]) <= 1800]
    late = [r for r in rows if int(r["seconds"]) >= end - 1800]
    lines = ["# Soak", "", f"Ran {end // 60} minutes, {len(rows)} samples.", ""]
    if not early or end < 3600:
        problems.append("too short to judge growth (needs an hour of samples)")
    else:
        lines += ["| | minutes 10-30 | last 30 minutes | change |", "|---|---|---|---|"]
        # None: memory, judged by the 10% and 8 MiB rule; a number: at most
        # that much growth; -1: shown, never judged. Of the memory only
        # RssAnon is judged: RssFile is pages of mapped files (the data
        # grows, and the kernel takes them back when it needs to).
        for key, unit, limit in [
            ("wasp_anon_kb", "KiB", None),
            ("wasp_file_kb", "KiB", -1),
            ("wasp_shmem_kb", "KiB", -1),
            ("wasp_rss_kb", "KiB", -1),
            ("wasp_fds", "", 8),
            ("wasp_threads", "", 8),
            ("shim_anon_kb", "KiB", None),
            ("shim_file_kb", "KiB", -1),
            ("shim_shmem_kb", "KiB", -1),
            ("shim_rss_kb", "KiB", -1),
            ("shim_fds", "", 8),
            ("data_kb", "KiB", -1),
        ]:
            if key not in rows[0]:
                continue
            a, b = median(early, key), median(late, key)
            lines.append(f"| {key} | {a} {unit} | {b} {unit} | {b - a:+} |")
            if limit is None:
                if b - a > max(a * 0.10, 8 * 1024):
                    problems.append(f"{key} grew from {a} to {b} KiB")
            elif limit >= 0 and b - a > limit:
                problems.append(f"{key} grew from {a} to {b}")
        peak = max(int(r["wasp_rss_kb"]) for r in rows)
        lines += [
            "",
            f"wasp's peak memory: {peak} KiB. Only RssAnon (`*_anon_kb`) growth fails the run;"
            " RssFile is mapped file pages, which follow the data and which the kernel can reclaim.",
        ]
        shim = out / "shim-memory.csv"
        if shim.exists():
            heap = list(csv.DictReader(open(shim)))
            h_early = [r for r in heap if 600 <= int(r["seconds"]) <= 1800]
            h_late = [r for r in heap if int(r["seconds"]) >= end - 1800]
            if h_early and h_late:
                lines += [
                    "",
                    "The shim's own view (Node `process.memoryUsage()`):",
                    "",
                    "| | minutes 10-30 | last 30 minutes | change |",
                    "|---|---|---|---|",
                ]
                for key in ("rss_kb", "heap_total_kb", "heap_used_kb", "external_kb", "array_buffers_kb",
                            "new_space_kb", "old_space_kb", "heap_limit_kb"):
                    if key not in heap[0]:
                        continue
                    a, b = median(h_early, key), median(h_late, key)
                    lines.append(f"| {key} | {a} KiB | {b} KiB | {b - a:+} |")
        db = out / "db-memory.csv"
        if db.exists():
            held = list(csv.DictReader(open(db)))
            d_early = [r for r in held if 600 <= int(r["seconds"]) <= 1800]
            d_late = [r for r in held if int(r["seconds"]) >= end - 1800]
            if d_early and d_late:
                lines += [
                    "",
                    "What the database holds in memory (wasp's admin socket, counts unless named bytes):",
                    "",
                    "| | minutes 10-30 | last 30 minutes | change |",
                    "|---|---|---|---|",
                ]
                for key in held[0]:
                    if key == "seconds":
                        continue
                    a, b = median(d_early, key), median(d_late, key)
                    lines.append(f"| {key} | {a} | {b} | {b - a:+} |")

    driver = (out / "driver.log").read_text(errors="replace")
    p99 = [int(m) for m in re.findall(r"p99 (\d+) us max", driver)]
    total = [l for l in driver.splitlines() if l.startswith("total:")]
    if p99:
        lines.append(
            f"Guest p99 by 30 s window: median {statistics.median(p99)} us, worst {max(p99)} us."
        )
    lines += ["", "```", *(total or ["(no total line)"]), "```"]
    if driver_code != 0:
        problems.append(f"the driver exited with {driver_code}")
    if stop_code != 0:
        problems.append(f"wasp's stop exited with {stop_code}")

    log = (out / "wasp.log").read_text(errors="replace").splitlines()
    errors = [l for l in log if '"level":"error"' in l]
    warns = [l for l in log if '"level":"warn"' in l]
    lines += ["", f"Log: {len(errors)} error lines, {len(warns)} warnings."]
    if errors:
        problems.append(f"{len(errors)} error lines in the log")
        lines += ["", "```", *errors[:20], "```"]
    events = {}
    for l in warns:
        m = re.search(r'"event":"([^"]+)"', l) or re.search(r'"message":"([^"]+)"', l)
        key = m.group(1) if m else "?"
        events[key] = events.get(key, 0) + 1
    if events:
        lines += ["", "Warnings by event:", ""]
        lines += [f"- {k}: {v}" for k, v in sorted(events.items(), key=lambda kv: -kv[1])]

    lines += ["", "Result: " + ("FAILED" if problems else "passed"), ""]
    lines += [f"- {p}" for p in problems]
    text = "\n".join(lines) + "\n"
    (out / "summary.md").write_text(text)
    print(text)
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
