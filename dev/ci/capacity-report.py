#!/usr/bin/env python3
"""The capacity run's report (summary.md) from its output folder: the
driver's `step` and `class` lines (driver.log), the samples
(samples.csv, from capacity-sample.py), the backups wasp logged
(wasp.log), and setup.txt (what was run, one line).

Per step: what was answered, latency by kind, errors, the database's
where saves wait, CPU, memory and threads. The knee is the first step where reads
or writes pass 500 ms at p99, more than 0.1% of requests go unanswered or
answer 5xx, or any is shed (503); it holds up to the step before.
setup.txt saying "reads only" marks a run of guest reads alone.

    capacity-report.py <output folder>
"""
import csv
import re
import sys
from pathlib import Path

KNEE_MS = 500.0
KNEE_SHARE = 0.001


def pairs(line):
    return dict(re.findall(r"(\w+)=(\S+)", line))


def main():
    out = Path(sys.argv[1])
    steps, classes = [], {}
    for line in (out / "driver.log").read_text(errors="replace").splitlines():
        if line.startswith("step "):
            steps.append(pairs(line))
        elif line.startswith("class "):
            p = pairs(line)
            classes[(p["users"], p["class"])] = p
    samples = list(csv.DictReader(open(out / "samples.csv"))) if (out / "samples.csv").exists() else []
    backups = []
    log = out / "wasp.log"
    if log.exists():
        for line in log.read_text(errors="replace").splitlines():
            if '"message":"backup made"' in line:
                ts = re.search(r'"timestamp":(\d+)', line)
                ms = re.search(r'"ms":(\d+)', line)
                if ts and ms:
                    backups.append((int(ts.group(1)) / 1e9, int(ms.group(1)), '"incremental":true' in line))
    setup = (out / "setup.txt").read_text(encoding="utf-8").strip() if (out / "setup.txt").exists() else ""

    def num(s, k, default=0.0):
        try:
            return float(s.get(k, default) or default)
        except ValueError:
            return default

    rows, knee, why, holds = [], None, "", None
    extra, waits = [], []
    for st in steps:
        users = st["users"]
        t0, t1 = float(st["from"]), float(st["to"])
        win = [s for s in samples if t0 <= float(s["t"]) <= t1 + 5]
        before = [s for s in samples if float(s["t"]) < t0]
        r = classes.get((users, "read"), {})
        w = classes.get((users, "write"), {})
        si = classes.get((users, "sign_in"), {})
        answered = num(st, "answered")
        bad = num(st, "no_answer") + num(st, "s5xx") - num(st, "s503")
        shed = num(st, "s503")
        # Where saves waited over the step, from wasp's counters.
        secs_w = max(t1 - t0, 1)
        if win and before:
            a, b = before[-1], win[-1]

            def d(k):
                return num(b, k) - num(a, k)

            def per(k, n):
                return d(k) / d(n) / 1000 if d(n) else 0.0

            publishes = d("publishes")
            waits.append(
                f"| {users} | {d('saves') / secs_w:.1f} | {per('save_lock_wait_us', 'saves'):.1f} "
                f"| {per('save_store_us', 'saves'):.1f} | {per('save_live_us', 'saves'):.1f} | {publishes / secs_w:.1f} "
                f"| {(d('publish_saves') / publishes) if publishes else 0:.1f} | {per('publish_us', 'publishes'):.1f} "
                f"| {per('publish_built_us', 'publishes'):.1f} | {num(b, 'hash_limit'):.0f}, {d('hash_busy_total') / secs_w:.1f} "
                f"| {d('wasp_write_bytes') / secs_w / 1e6:.1f} | {d('wasp_syscw') / secs_w:.0f} |"
            )
        secs = max(t1 - t0, 1)
        wasp_cores = sum(num(s, "wasp_cores") for s in win) / len(win) if win else 0
        shim_cores = sum(num(s, "shim_cores") for s in win) / len(win) if win else 0
        driver_cores = sum(num(s, "driver_cores") for s in win) / len(win) if win else 0
        busiest = 0
        for s in win:
            each = [int(x) for x in s["cpu_each_pct"].split(";") if x]
            if each:
                busiest = max(busiest, max(each))
        anon = max((num(s, "wasp_anon_kb") for s in win), default=0) / 1024
        threads = max((num(s, "wasp_threads") for s in win), default=0)
        held = [b for b in backups if t0 - 60 <= b[0] <= t1 + 5]
        rows.append(
            f"| {users} | {num(st, 'per_s'):.0f} "
            f"| {num(r, 'p50_ms'):.0f} / {num(r, 'p99_ms'):.0f} / {num(r, 'p999_ms'):.0f} "
            f"| {num(w, 'p50_ms'):.0f} / {num(w, 'p99_ms'):.0f} / {num(w, 'p999_ms'):.0f} "
            f"| {num(si, 'p99_ms'):.0f} "
            f"| {bad:.0f} | {shed:.0f} "
            f"| {wasp_cores:.2f} + {shim_cores:.2f} | {busiest} | {anon:.0f} | {threads:.0f} |"
        )
        extra.append(
            f"| {users} | "
            + " | ".join(
                f"{num(classes.get((users, k), {}), 'per_s'):.1f}: {num(classes.get((users, k), {}), 'p99_ms'):.0f}"
                for k in ("read", "sign_in", "sign_in_page", "password", "probe", "account", "write", "save_probe", "upload", "download")
            )
            + f" | {driver_cores:.2f} | "
            + (", ".join(f"{ms} ms{' (incremental)' if inc else ''}" for _, ms, inc in held) or "none")
            + f" | {st.get('last_error', 'none').replace('_', ' ')[:120]} |"
        )
        if knee is None:
            reasons = []
            if num(r, "p99_ms") > KNEE_MS:
                reasons.append(f"reads p99 {num(r, 'p99_ms'):.0f} ms")
            if num(w, "p99_ms") > KNEE_MS:
                reasons.append(f"writes p99 {num(w, 'p99_ms'):.0f} ms")
            total = answered + num(st, "no_answer")
            if total and bad / total > KNEE_SHARE:
                reasons.append(f"{bad:.0f} unanswered or 5xx")
            if shed:
                reasons.append(f"{shed:.0f} shed (503)")
            if reasons:
                knee, why = users, ", ".join(reasons)
            else:
                holds = users

    lines = ["# Capacity", ""]
    if setup:
        lines += [setup, ""]
    mix = (
        "guest reads only"
        if "reads only" in setup
        else "90% guest reads, 5% sign-ins and account pages, 3% listing saves, 1% picture uploads, "
        "1% large downloads"
    )
    lines += [
        "Each visitor sends a request about once a second (exponential pauses, 1 s on average): "
        f"{mix}. Each step is measured after its first 30 s.",
        "",
        "| Visitors | Answered/s | Reads p50 / p99 / p99.9 ms | Saves p50 / p99 / p99.9 ms | Sign-in p99 ms "
        "| Unanswered + 5xx | Shed 503 "
        "| CPU cores wasp + shim | Busiest CPU % | wasp RssAnon MiB | wasp threads |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ] + rows
    lines += [
        "",
        f"**Holds:** {f'up to {holds} visitors' if holds else 'no step'} with reads and saves under 500 ms at p99 and no 503. "
        f"**Knee:** {f'{knee} visitors ({why}).' if knee else 'not reached at these steps.'}",
        "",
        "Per kind of request, answered/s: p99 ms (sign-in is every request of a sign-in; its page loads and its password "
        "check, the form post that hashes, are also shown apart; probe checks are the fixed-rate password probe's "
        "own, probe saves the fixed-rate save probe's); the driver's CPU; backups that landed in the step; "
        "the last error:",
        "",
        "| Visitors | Reads | Sign-in | Sign-in pages | Password checks | Probe checks | Account | Saves | Probe saves "
        "| Uploads | Downloads | Driver cores | Backups | Last error |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|---|---|",
    ] + extra
    lines += [
        "",
        "Where saves wait, means in ms over the step: saves/s, waiting for the writer's lock, the store's write "
        "(the database commit), from the write until live, publishes/s, saves per publish, a publish, the feed "
        "and sitemap made again in it, the password hashing limit and checks answered busy/s, and wasp's writes "
        "to storage (MB/s, write calls/s):",
        "",
        "| Visitors | Saves/s | Lock wait | Store | Until live | Publishes/s | Saves per publish | Publish | Feed + sitemap "
        "| Hashing limit, busy/s | Written MB/s | Write calls/s |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|",
    ] + waits
    (out / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
