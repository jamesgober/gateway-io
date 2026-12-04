#!/usr/bin/env python3
"""Reads a soak's output folder (samples.csv, driver.log, wasp.log), writes
summary.md, and exits non-zero on growth, an error line, a driver failure or
an unclean stop, or a backup that slows requests.

Growth is judged after a warm-up: the median of the samples in minutes 10
to 30 against the median of the last 30 minutes. A process's own memory
(RssAnon) may grow by at most 10% and 8 MiB together; open files and
threads by at most 8. Mapped file pages (RssFile), shared memory and the
total are shown but not judged.

Backups made while the driver ran are matched to the driver's 30 s
windows (driver-start.txt and the "backup made" log lines, which say how
long writes waited): a backup's worst window p99 may be at most three
times the other windows' 95th percentile, and never fails under 20 ms.

    soak-check.py <output folder> <driver exit code> <stop exit code>
"""
import csv
import re
import statistics
import sys
from pathlib import Path


def median(rows, key):
    return statistics.median(int(r[key]) for r in rows) if rows else 0


# A backup's windows may be no worse than this many times the 95th
# percentile of the other windows' p99, and never fail under this.
BACKUP_TIMES = 3
BACKUP_FLOOR_US = 20_000


def backups_under_load(out, driver, log):
    """The lines for the backups made while the driver ran, and a problem
    when a backup's windows stand out from the rest."""
    start = out / "driver-start.txt"
    if not start.exists():
        return [], None
    t0 = int(start.read_text().split()[0])
    # Each driver window covers the 30 s before the second it is named by.
    windows = [
        (int(s), int(p99), int(mx))
        for s, p99, mx in re.findall(r"^\s*(\d+) s: \d+ answered.*p99 (\d+) us max (\d+) us", driver, re.M)
    ]
    if not windows:
        return [], None
    end = windows[-1][0]
    made = []
    for l in log:
        if '"message":"backup made"' not in l:
            continue
        ts = re.search(r'"timestamp":(\d+)', l)
        ms = re.search(r'"ms":(\d+)', l)
        if not ts or not ms:
            continue
        done = (int(ts.group(1)) - t0) / 1e9
        began = done - int(ms.group(1)) / 1000
        if 0 <= began <= end:
            made.append((began, done, int(ms.group(1)), '"incremental":true' in l))
    if not made:
        return ["", "No backup was made while the driver ran."], None
    near = set()
    for began, done, _, _ in made:
        for s, _, _ in windows:
            if s > began and s - 30 <= done + 30:
                near.add(s)
    rest = sorted(p for s, p, _ in windows if s not in near)
    if not rest:
        return [], None
    p95 = rest[min(len(rest) - 1, int(len(rest) * 0.95))]
    limit = max(BACKUP_FLOOR_US, BACKUP_TIMES * p95)
    lines = [
        "",
        f"Backups under load: the windows during each against the other windows "
        f"(p99 95th percentile {p95} us; a backup's may reach {limit} us):",
        "",
        "| began (s) | kind | writes waited | worst window p99 | worst max |",
        "|---|---|---|---|---|",
    ]
    problem = None
    for began, done, ms, incremental in made:
        mine = [(p, mx) for s, p, mx in windows if s > began and s - 30 <= done + 30]
        worst = max((p for p, _ in mine), default=0)
        worst_max = max((mx for _, mx in mine), default=0)
        kind = "append" if incremental else "base"
        lines.append(f"| {began:.0f} | {kind} | {ms} ms | {worst} us | {worst_max} us |")
        if worst > limit and problem is None:
            problem = f"the backup at {began:.0f} s slowed requests: window p99 {worst} us over {limit} us"
    return lines, problem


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
    backup_lines, backup_problem = backups_under_load(out, driver, log)
    lines += backup_lines
    if backup_problem:
        problems.append(backup_problem)
    rows_cpu = [r for r in rows if r.get("cpu_steal_pct") not in (None, "")]
    if rows_cpu:
        steal = [int(r["cpu_steal_pct"]) for r in rows_cpu]
        busy = [int(r["cpu_busy_pct"]) for r in rows_cpu]
        lines += [
            "",
            f"The runner: CPU busy median {statistics.median(busy)}%, worst {max(busy)}%;"
            f" steal median {statistics.median(steal)}%, worst {max(steal)}%.",
        ]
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
