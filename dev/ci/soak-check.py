#!/usr/bin/env python3
"""Reads a soak's output folder (samples.csv, driver.log, wasp.log), writes
summary.md, and exits non-zero on growth, an error line, a driver failure or
an unclean stop, or a backup that slows requests.

Growth is judged after an hour's warm-up (the database's caches and write
buffers fill in the first fifty minutes or so): the median of the samples
in minutes 60 to 70 against the median of the last 20 minutes, so a run
needs two hours. wasp's own memory (RssAnon) may grow by at most 8 MiB
plus what the database's bounded memory grew by in the same time (the
byte counts its admin socket reports, db-memory.csv); the shim's by at most
8 MiB. Open files and threads may grow by at most 8. Mapped file pages
(RssFile), shared memory and the total are shown but not judged.

On a glibc build (malloc-stats-*.txt present) wasp's RssAnon is a backstop
only, judged peak to peak: its highest sample in the last 20 minutes may
be at most 24 MiB (plus the database's growth) over its highest from
minute 30 to minute 70. glibc keeps freed memory for reuse, grows what it
keeps in steps of a few MiB at any time in the run and gives it back in
large drops, so RssAnon there moves with the allocator rather than the
program, and a median taken in a trough reads as growth. What is judged closely is glibc's own count of
the bytes in use less the database's bounded memory read from the admin
socket at the same moment (its write buffers fill and empty by several MiB
within minutes). Each point is three readings a few seconds apart, the
database asked just before and just after each (wasp is stopped while glibc
counts), and the median of the readings where those two agree is used. Points are
asked three times in minutes 60 to 70 and three times in
the last 20 minutes: the medians may differ by at most 8 MiB. It is
asked once more 2 minutes before the end, and since the heap is flat by
the last 20 minutes, that reading may be at most 512 KiB over the median
of the three before it. On a run of 4 hours or more (the weekly long
soak) it is also asked three times just after 3 hours, and the median of
those against the median of the last 20 minutes may differ by at most
2 MiB: long after the heap has gone flat, a slow leak still shows there.
Since that
trusts the database's own count, every run also fails when the database
reports holding more than its configured budget (budget_held_bytes over
budget_bytes in any sample).

The sessions the database holds may grow from minutes 60-70 to the last
20 minutes only by about the sign-ins made over that span: an ended
session stays until it would have expired, and a session bound to a device
keeps the two tokens its proofs replaced last (three entries in all), but
further proofs must not add any.

Backups made while the driver ran are matched to the driver's 30 s
windows (driver-start.txt and the "backup made" log lines, which say how
long writes waited): the windows that overlap the backup or the 5 s after
it, while the writes it held drain. A backup's worst window p99 may be at
most three times the other windows' 95th percentile, and never fails under
20 ms, and a backup may hold writes for less than 1 s. The summary also
counts the slow windows across the whole run (p99 over 5 ms, max over
100 ms), so a noisy runner shows.

    soak-check.py <output folder> <driver exit code> <stop exit code>
"""
import csv
import re
import statistics
import sys
from pathlib import Path


def median(rows, key):
    return statistics.median(int(r[key]) for r in rows) if rows else 0


# The growth window: a baseline after the warm-up, against the run's end.
WARM_S = 3600
BASE_S = 600
LATE_S = 1200
GROWTH_MARGIN_KB = 8 * 1024
# wasp's RssAnon on a glibc build, a backstop over the heap count: the
# peak of the last 20 minutes against the peak from this far into the run
# to the end of the baseline window.
GLIBC_ANON_KB = 24 * 1024
GLIBC_PEAK_FROM_S = 1800
WINDOW = "| | minutes 60-70 | last 20 minutes | change |"
# The database's own memory, bounded by its settings (db-memory.csv, bytes).
# store_held_bytes is the stores' write buffers, caches, indexes and
# compactions together.
BOUNDED_BYTES = ("store_held_bytes", "snapshot_bytes", "ship_buffer_bytes", "feed_bytes")
# The session table (nex-db 0.9.38's session_bytes) is no leak either: it
# grows with sign-ins and device proofs and keeps each entry up to 24 hours,
# so it keeps growing through any long run. nex-db counts what it
# allocates; glibc holds more than that for the same entries (chunk headers
# and rounding on many small allocations), so the checks take out
# SESSION_K times what nex-db counts. Calibrated once, on the weekly long
# soak's build (glibc, devices on, nex-db 0.9.38), run 48882280542 of
# 2026-12-11: from just after 3 hours to the last 20 minutes the heap
# outside the database grew 2039 KiB while session_bytes grew 1480 KiB
# (1.38); over the whole run, 7774 KiB against 4977 KiB (1.56). Calibrate
# again only when nex-db changes its session table.
SESSION_K = 1.4


def db_held(r):
    """The database's memory the checks take out, in bytes, from one row of
    db-memory.csv or db-memory-stats.csv: its bounded memory, and SESSION_K
    times the session table when the row has it."""
    held = sum(int(r[k]) for k in BOUNDED_BYTES if r.get(k))
    if r.get("session_bytes"):
        held += SESSION_K * int(r["session_bytes"])
    return int(held)


# glibc's account of wasp's heap (malloc-stats-<name>.txt, from
# soak-linux.sh, with the database's numbers at the same moment in
# db-memory-stats.csv): the points in the two windows, then the ones after
# the traffic, shown only.
STATS_BASE = ("62min", "66min", "70min")
STATS_LATE = ("late-1", "late-2", "late-3")
STATS_AFTER = ("end", "quiet")
# A closer look at the end: the heap in use (outside the database) is flat
# by the last 20 minutes, so a reading 2 minutes before the end may be at
# most this much over the median of the three late readings. A leak of
# 1 KiB/s adds about 600 KiB over that span; a slower one is left to the
# long soak.
STATS_LAST = "late-4"
TAIL_MARGIN_KB = 512
# The weekly long soak (4 hours or more): three readings just after 3
# hours against the last 20 minutes. A leak of 0.5 KiB/s adds about
# 3.6 MiB over that span on a 19200 s run; neighbouring readings differ by
# up to about 0.7 MiB (run 48882280542), so even with the readings against
# it a leak that size still fails.
STATS_3H = ("3h-1", "3h-2", "3h-3")
LONG_FROM_RUN_S = 14400
LONG_MARGIN_KB = 2048


# Each point is up to this many readings (soak-linux.sh), each with the
# database asked just before and just after glibc counts. A reading whose
# two database figures differ by more than BRACKET_KB caught the database
# moving (a flush, a compaction) and is not used. A point with readings but
# none that agree is UNSTABLE, and a judged point that is fails the run.
STATS_READINGS = 3
BRACKET_KB = 256
UNSTABLE = "no stable reading"


def unstable_points(points, judged):
    """A problem for each judged point where the database moved around every
    reading: such a point is never skipped and never passes."""
    return [
        f"{UNSTABLE} at {n}: the database's bounded memory moved by more than {BRACKET_KB} KiB around"
        f" every one of the {STATS_READINGS} readings"
        for n in judged
        if points.get(n) == UNSTABLE
    ]


def glibc_total(f):
    """glibc's bytes taken from the system and in use, in KiB, from one
    malloc_stats file; None when it holds no total."""
    if not f.exists():
        return None
    m = re.search(
        r"Total \(incl\. mmap\):\s*system bytes\s*=\s*(\d+)\s*in use bytes\s*=\s*(\d+)", f.read_text(errors="replace")
    )
    return (int(m.group(1)) // 1024, int(m.group(2)) // 1024) if m else None


def glibc_heap(out, name, held):
    """At one point, in KiB: glibc's bytes taken from the system and in use
    for all of wasp's heap, the database's bounded memory, and what is in
    use outside it; None when glibc or the database did not answer. With
    several readings, the one whose in-use-outside figure is the median of
    the readings where the database held still, and UNSTABLE when it held
    still in none of them."""
    readings = []
    for i in range(1, STATS_READINGS + 1):
        total = glibc_total(out / f"malloc-stats-{name}.{i}.txt")
        before, after = held.get(f"{name}.{i}.before"), held.get(f"{name}.{i}.after")
        if total and before is not None and after is not None:
            db = (before + after) // 2
            readings.append((total[0], total[1], db, total[1] - db, abs(after - before)))
    if readings:
        still = [r for r in readings if r[4] <= BRACKET_KB]
        if not still:
            return UNSTABLE
        mid = statistics.median_low(r[3] for r in still)
        return next(r[:4] for r in still if r[3] == mid)
    # Runs from before the paired readings: one reading, the database asked just before it.
    total = glibc_total(out / f"malloc-stats-{name}.txt")
    if not total or name not in held:
        return None
    return total[0], total[1], held[name], total[1] - held[name]


# Sessions the database holds may grow with sign-ins only: an ended
# session stays until it would have expired. A session bound to a device
# also keeps the two tokens its proofs replaced last, so once it has
# proved it holds three entries, however often it proves after that. The
# growth from minutes 60-70 to the last 20 minutes is held to the run's
# sign-in rate over that span (a bound sign-in that proves counting three),
# with this much slack on the rate and this many sessions besides.
SESSIONS_RATE_SLACK = 1.25
SESSIONS_MARGIN = 16
KEPT_TOKENS = 2


def sessions_follow_sign_ins(out, d_early, d_late, problems):
    """Checks that the sessions held grew by no more than the sign-ins
    made over the same span; returns the summary lines."""
    driver = (out / "driver.log").read_text(errors="replace") if (out / "driver.log").exists() else ""
    members = sum(int(n) for n in re.findall(r"^\s*\d+ s: members: sign-ins (\d+)", driver, re.M))
    bound = sum(int(n) for n in re.findall(r"^\s*\d+ s: bound: sign-ins (\d+)", driver, re.M))
    sign_ins = members + bound
    ran = re.search(r"^total: \d+ answered in (\d+) s", driver, re.M)
    ran_s = int(ran.group(1)) if ran else 0
    proofs = re.search(r"bound proofs (\d+)", driver)
    entries = members + bound * (1 + KEPT_TOKENS if proofs and int(proofs.group(1)) else 1)
    a, b = median(d_early, "sessions"), median(d_late, "sessions")
    span = median(d_late, "seconds") - median(d_early, "seconds")
    allowed = int(entries / ran_s * span * SESSIONS_RATE_SLACK) + SESSIONS_MARGIN if ran_s else SESSIONS_MARGIN
    lines = [
        "",
        f"Sessions held: median {a} in minutes 60-70, {b} in the last 20 minutes ({b - a:+});"
        f" {sign_ins} sign-ins in {ran_s} s"
        + (f" ({bound} bound to devices) and {proofs.group(1)} device proofs" if proofs else "")
        + f", so at most {allowed} more allowed over these {span} s.",
    ]
    if b - a > allowed:
        problems.append(
            f"the sessions held grew from {a} to {b}, more than the sign-ins allow ({allowed}):"
            " something other than a sign-in adds sessions"
        )
    return lines


def base_rows(rows):
    return [r for r in rows if WARM_S <= int(r["seconds"]) <= WARM_S + BASE_S]


def late_rows(rows, end):
    return [r for r in rows if int(r["seconds"]) >= end - LATE_S]


def peak_rows(rows):
    return [r for r in rows if GLIBC_PEAK_FROM_S <= int(r["seconds"]) <= WARM_S + BASE_S]


# A backup's windows may be no worse than this many times the 95th
# percentile of the other windows' p99, and never fail under this.
BACKUP_TIMES = 3
BACKUP_FLOOR_US = 20_000
# A backup's windows run this long past its end, while the writes it held
# drain.
BACKUP_DRAIN_S = 5
# A backup may hold writes for less than this, whatever the windows show.
BACKUP_HOLD_MS = 1_000
# The slow windows counted across the run, to show a noisy runner.
NOISE_P99_US = 5_000
NOISE_MAX_US = 100_000


def during(s, began, done):
    """Whether the driver window named by second `s` (the 30 s before it)
    overlaps the backup from `began` to `done` or its drain."""
    return s > began and s - 30 < done + BACKUP_DRAIN_S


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
            if during(s, began, done):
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
        mine = [(p, mx) for s, p, mx in windows if during(s, began, done)]
        worst = max((p for p, _ in mine), default=0)
        worst_max = max((mx for _, mx in mine), default=0)
        kind = "append" if incremental else "base"
        lines.append(f"| {began:.0f} | {kind} | {ms} ms | {worst} us | {worst_max} us |")
        if ms >= BACKUP_HOLD_MS and problem is None:
            problem = f"the backup at {began:.0f} s held writes for {ms} ms ({BACKUP_HOLD_MS} ms or more fails)"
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
    early = base_rows(rows)
    late = late_rows(rows, end)
    lines = ["# Soak", "", f"Ran {end // 60} minutes, {len(rows)} samples.", ""]
    db = out / "db-memory.csv"
    held = list(csv.DictReader(open(db))) if db.exists() else []
    d_early, d_late = base_rows(held), late_rows(held, end)
    # What the database's bounded memory grew by, in KiB: wasp's RssAnon
    # may follow it, plus the margin.
    db_growth_kb = 0
    if d_early and d_late:
        grew = statistics.median(db_held(r) for r in d_late) - statistics.median(db_held(r) for r in d_early)
        db_growth_kb = max(0, int(grew) // 1024)
    # The database's own count is trusted below, so it must keep to its
    # configured budget.
    budgeted = [r for r in held if int(r.get("budget_bytes") or 0) > 0]
    if budgeted:
        most = max(budgeted, key=lambda r: int(r["budget_held_bytes"]))
        lines += [
            f"The database's memory budget: {int(most['budget_bytes']) // 1024} KiB; the most it held:"
            f" {int(most['budget_held_bytes']) // 1024} KiB (at {most['seconds']} s).",
            "",
        ]
        if int(most["budget_held_bytes"]) > int(most["budget_bytes"]):
            problems.append(
                f"the database held {most['budget_held_bytes']} bytes at {most['seconds']} s,"
                f" over its budget of {most['budget_bytes']} bytes"
            )
    # A glibc build: wasp's heap is judged by glibc's bytes in use.
    glibc = any(out.glob("malloc-stats-*.txt"))
    if not early or end < 2 * WARM_S:
        problems.append("too short to judge growth (needs two hours of samples)")
    else:
        lines += [WINDOW, "|---|---|---|---|"]
        anon_peaks = None
        # None: memory, judged by the margin (wasp's also by what the
        # database's bounded memory grew); a number: at most that much
        # growth; -1: shown, never judged. Of the memory only RssAnon is
        # judged: RssFile is pages of mapped files (the data grows, and the
        # kernel takes them back when it needs to).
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
            if limit is None and key == "wasp_anon_kb" and glibc:
                allowed = GLIBC_ANON_KB + db_growth_kb
                pa = max(int(r[key]) for r in peak_rows(rows))
                pb = max(int(r[key]) for r in late)
                anon_peaks = (
                    f"wasp's RssAnon peak: {pa} KiB from minute {GLIBC_PEAK_FROM_S // 60} to minute"
                    f" {(WARM_S + BASE_S) // 60}, {pb} KiB in the last 20 minutes ({pb - pa:+});"
                    f" at most {allowed} KiB more allowed."
                )
                if pb - pa > allowed:
                    problems.append(f"{key} peaked {pb - pa} KiB higher at the end ({pa} to {pb} KiB, at most {allowed} KiB allowed)")
            elif limit is None:
                allowed = GROWTH_MARGIN_KB + (db_growth_kb if key.startswith("wasp_") else 0)
                if b - a > allowed:
                    problems.append(f"{key} grew from {a} to {b} KiB (at most {allowed} KiB allowed)")
            elif limit >= 0 and b - a > limit:
                problems.append(f"{key} grew from {a} to {b}")
        peak = max(int(r["wasp_rss_kb"]) for r in rows)
        lines += [
            "",
            f"wasp's peak memory: {peak} KiB. Only RssAnon (`*_anon_kb`) growth fails the run;"
            " RssFile is mapped file pages, which follow the data and which the kernel can reclaim.",
            f"wasp's RssAnon may grow by {GLIBC_ANON_KB if glibc else GROWTH_MARGIN_KB} KiB plus the database's"
            " bounded memory growth"
            f" ({db_growth_kb} KiB in this run)" + (", judged peak to peak on this glibc build." if glibc else "."),
        ]
        if anon_peaks:
            lines.append(anon_peaks)
        if glibc:
            at = out / "db-memory-stats.csv"
            db_at = {
                r["seconds"]: db_held(r) // 1024
                for r in (csv.DictReader(open(at)) if at.exists() else [])
            }
            long = end >= LONG_FROM_RUN_S
            names = STATS_BASE + (STATS_3H if long else ()) + STATS_LATE + (STATS_LAST,) + STATS_AFTER
            got = {n: glibc_heap(out, n, db_at) for n in names}
            problems += unstable_points(got, STATS_BASE + (STATS_3H if long else ()) + STATS_LATE + (STATS_LAST,))
            # Only readings from here on; an unstable point reads as no answer.
            points = {n: (p if isinstance(p, tuple) else None) for n, p in got.items()}
            lines += [
                "",
                "This is a glibc build, so wasp's RssAnon is held only to the wider peak limit above. Judged"
                " closely instead: glibc's own count of the bytes in use, less the database's bounded memory"
                " at the same moment. Each point is the median of up to"
                f" {STATS_READINGS} readings a few seconds apart, counting only those where the database's figure"
                f" asked just before and just after glibc counted agree within {BRACKET_KB} KiB. In KiB:",
                "",
                "| asked | taken from the system | in use | the database's bounded memory | in use outside it |",
                "|---|---|---|---|---|",
            ]
            lines += [
                f"| {n} | {p[0]} | {p[1]} | {p[2]} | {p[3]} |" if p else f"| {n} | {UNSTABLE if got[n] == UNSTABLE else 'no answer'} | | | |"
                for n, p in points.items()
            ]
            in_base = [points[n][3] for n in STATS_BASE if points[n]]
            in_late = [points[n][3] for n in STATS_LATE if points[n]]
            if len(in_base) < 2 or len(in_late) < 2:
                problems.append("glibc did not say what wasp's heap holds in minutes 60-70 or in the last 20 minutes")
            else:
                a, b = statistics.median(in_base), statistics.median(in_late)
                lines += [
                    "",
                    f"In use outside the database's bounded memory: median {a} KiB in minutes 60-70,"
                    f" {b} KiB in the last 20 minutes ({b - a:+}), at most {GROWTH_MARGIN_KB} KiB of growth allowed.",
                ]
                if b - a > GROWTH_MARGIN_KB:
                    problems.append(
                        f"wasp's heap in use outside the database grew from {a} to {b} KiB"
                        f" (at most {GROWTH_MARGIN_KB} KiB allowed)"
                    )
            last = points[STATS_LAST]
            if len(in_late) < 2 or not last:
                problems.append("glibc did not say what wasp's heap holds just before the end")
            else:
                a, b = statistics.median(in_late), last[3]
                lines.append(
                    f"In use outside the database's bounded memory at the very end: median {a} KiB in the last 20"
                    f" minutes, {b} KiB 2 minutes before the end ({b - a:+}), at most {TAIL_MARGIN_KB} KiB of growth allowed."
                )
                if b - a > TAIL_MARGIN_KB:
                    problems.append(
                        f"wasp's heap in use outside the database kept growing at the end, from {a} to {b} KiB"
                        f" (at most {TAIL_MARGIN_KB} KiB allowed)"
                    )
            if end >= LONG_FROM_RUN_S:
                in_3h = [points[n][3] for n in STATS_3H if points[n]]
                if len(in_3h) < 2 or len(in_late) < 2:
                    problems.append("glibc did not say what wasp's heap holds just after 3 hours")
                else:
                    a, b = statistics.median(in_3h), statistics.median(in_late)
                    lines.append(
                        f"In use outside the database's bounded memory, long run: median {a} KiB just after 3 hours,"
                        f" {b} KiB in the last 20 minutes ({b - a:+}), at most {LONG_MARGIN_KB} KiB of growth allowed."
                    )
                    if b - a > LONG_MARGIN_KB:
                        problems.append(
                            f"wasp's heap in use outside the database grew from {a} KiB after 3 hours to {b} KiB"
                            f" at the end (at most {LONG_MARGIN_KB} KiB allowed)"
                        )
        shim = out / "shim-memory.csv"
        if shim.exists():
            heap = list(csv.DictReader(open(shim)))
            h_early, h_late = base_rows(heap), late_rows(heap, end)
            if h_early and h_late:
                lines += [
                    "",
                    "The shim's own view (Node `process.memoryUsage()`):",
                    "",
                    WINDOW,
                    "|---|---|---|---|",
                ]
                for key in ("rss_kb", "heap_total_kb", "heap_used_kb", "external_kb", "array_buffers_kb",
                            "new_space_kb", "old_space_kb", "heap_limit_kb"):
                    if key not in heap[0]:
                        continue
                    a, b = median(h_early, key), median(h_late, key)
                    lines.append(f"| {key} | {a} KiB | {b} KiB | {b - a:+} |")
        if d_early and d_late:
            lines += [
                "",
                "What the database holds in memory (wasp's admin socket, counts unless named bytes):",
                "",
                WINDOW,
                "|---|---|---|---|",
            ]
            for key in held[0]:
                if key == "seconds":
                    continue
                a, b = median(d_early, key), median(d_late, key)
                lines.append(f"| {key} | {a} | {b} | {b - a:+} |")
            if "sessions" in held[0]:
                lines += sessions_follow_sign_ins(out, d_early, d_late, problems)

    driver = (out / "driver.log").read_text(errors="replace")
    tails = [(int(p), int(mx)) for p, mx in re.findall(r"p99 (\d+) us max (\d+) us", driver)]
    p99 = [p for p, _ in tails]
    total = [l for l in driver.splitlines() if l.startswith(("total:", "big file:"))]
    if p99:
        lines.append(
            f"Guest p99 by 30 s window: median {statistics.median(p99)} us, worst {max(p99)} us."
        )
        slow = sum(1 for p, _ in tails if p > NOISE_P99_US)
        stalls = sum(1 for _, mx in tails if mx > NOISE_MAX_US)
        lines.append(
            f"Slow windows across the run: {slow} of {len(tails)} with p99 over {NOISE_P99_US} us,"
            f" {stalls} with a max over {NOISE_MAX_US} us."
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


def self_test():
    """Checks the reading of glibc points against made-up files; run with
    --self-test (CI does, on every change)."""
    import tempfile
    import unittest

    def stats(in_use_kb):
        return "".join(
            line + "\n"
            for line in (
                "Total (incl. mmap):",
                f"system bytes     = {200000 * 1024}",
                f"in use bytes     = {in_use_kb * 1024}",
            )
        )

    class Points(unittest.TestCase):
        def setUp(self):
            self.dir = tempfile.TemporaryDirectory()
            self.out = Path(self.dir.name)

        def tearDown(self):
            self.dir.cleanup()

        def readings(self, name, rows):
            """rows: (in use KiB, database before KiB, database after KiB) per reading."""
            held = {}
            for i, (in_use, before, after) in enumerate(rows, 1):
                (self.out / f"malloc-stats-{name}.{i}.txt").write_text(stats(in_use))
                held[f"{name}.{i}.before"], held[f"{name}.{i}.after"] = before, after
            return held

        def test_median_of_stable_readings(self):
            held = self.readings("late-1", [(110000, 9000, 9000), (110500, 9000, 9100), (109000, 9000, 9000)])
            self.assertEqual(glibc_heap(self.out, "late-1", held), (200000, 110000, 9000, 101000))

        def test_a_reading_where_the_database_moved_is_left_out(self):
            held = self.readings("late-2", [(110000, 9000, 9000), (130000, 30000, 4000), (110200, 9000, 9000)])
            self.assertEqual(glibc_heap(self.out, "late-2", held)[3], 101000)

        def test_no_stable_reading_fails_the_run(self):
            held = self.readings("late-4", [(110000, 9000, 12000), (110000, 15000, 9000), (110000, 4000, 9000)])
            point = glibc_heap(self.out, "late-4", held)
            self.assertEqual(point, UNSTABLE)
            problems = unstable_points({"late-4": point, "late-3": (1, 2, 3, 4)}, ("late-3", "late-4"))
            self.assertEqual(len(problems), 1)
            self.assertTrue(problems[0].startswith(f"{UNSTABLE} at late-4"))

        def test_an_unstable_point_after_the_traffic_is_shown_only(self):
            self.assertEqual(unstable_points({"end": UNSTABLE}, ("late-4",)), [])

        def test_a_run_from_before_the_paired_readings(self):
            (self.out / "malloc-stats-62min.txt").write_text(stats(100000))
            self.assertEqual(glibc_heap(self.out, "62min", {"62min": 8000}), (200000, 100000, 8000, 92000))

        def test_no_answer(self):
            self.assertIsNone(glibc_heap(self.out, "66min", {}))

    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Points))
    sys.exit(0 if result.wasSuccessful() else 1)


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        self_test()
    main()
