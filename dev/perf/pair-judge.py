# Judges paired capacity runs: folders wsl-cap-<prefix>-<step>-<i>-main and
# wsl-cap-<prefix>-<step>-<i>-<arm> under <results dir>. A pair is valid when
# both halves' host CPU outside WSL (mean over the step, from the sampler's
# CSV) is at most 25% and the halves differ by at most 5 points. Prints each
# pair's p99 ratios (arm over main) and the median over valid pairs per step.
#
# The check, fixed before any run that uses it, is written in README.md
# ("The check"). In short: a step passes when the median ratio over its
# valid pairs is at most 1.10 for reads and saves, and the password check
# is within its own limit. The password check is the fixed-rate probe's p99
# when the results have one (at least 5,000 probe sign-ins in each half),
# gated at PROBE_BAR for the step, which comes from a 7-pair A/A run under
# the probe, once there are 7 valid pairs (reported, not gated, until
# then); else the visitors' own password
# posts at 1.10; else (results from before the split) the combined sign-in
# at 1.10. Saves work the same way: with the fixed-rate save probe in the
# results (at least 2,500 probe saves in each half) its p99 is gated at
# SAVE_PROBE_BAR for the step, from a 7-pair A/A, once there are 7 valid
# pairs, and the visitors' saves are reported; without it the visitors'
# saves at 1.10. Everything else printed is reported, not gated.
#
# Syncs per save, from the counting halves (wsl-cap-<prefix>-<step>-sync-main
# and -sync-<arm>, dev/perf/pair-run.sh): wasp under strace with the save
# probe its only writer, so sign-ins, which go through the same commit log,
# don't mix in. Every sync call to any file (syncs.txt) over the save
# probe's saves answered 303 (driver.log). Both halves must have run the
# same probe rate (within 2%) and length, so the store's group commit
# batches alike; if not the step is OVER until they are run again. A step
# fails when the arm's ratio to
# main is under SYNC_FLOOR (a save that skips a sync is free on tmpfs and
# would look faster), and is flagged for a look on a real disk when it is
# over SYNC_FLAG. Without counting halves the step has no sync check, and
# says so. Pairs from before the counting halves carry their own count
# (sessions mixed in), shown per pair and reported only.
#
# Each half also shows the disk gate's wait before its driver started
# (iogate.txt; <half>.iogate for runs before the gate moved), the store's
# mean ms per save over its first measured minute, its largest size, the
# most of /dev/shm in use and the least memory available (samples.csv), and
# the host's C: drive over the step (host-disk.csv, reported only). A pair
# stopped at the disk gate or by the tmpfs guard
# (<prefix>-<step>-<n>-invalid.log, or -iogate.log from before) is invalid
# and counted as such.
#
# Usage: python pair-judge.py <results dir> <prefix> <arm> <host CPU csv> [<host disk csv>]
import csv, glob, os, re, statistics, sys

root, PREFIX, ARM, CPU = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
DISK = sys.argv[5] if len(sys.argv) > 5 else os.path.join(root, "host-disk.csv")
SYNC_FLOOR, SYNC_FLAG = 0.98, 1.10
LIMIT, SPREAD, BAR, PROBE_MIN = 25.0, 5.0, 1.10, 5000
# The probe's limit: set from the A/A run under the probe (README, "The
# check") before any change is judged on it.
# Per step, from a 7-pair A/A; a step not here has the probe reported only.
PROBE_BAR = {"1000": 1.21}
# Valid pairs the probe needs before it gates (README, "The check").
PROBE_PAIRS = 7
# The save probe's limit per step, from a 7-pair A/A under the disk gate
# (README, "The check"); a step not here has the save probe reported only.
SAVE_PROBE_BAR = {}
# The same for runs with the store on tmpfs (since 2026-12-16), from their
# own A/A: a step's pairs all on tmpfs are judged on these.
PROBE_BAR_TMPFS = {}
SAVE_PROBE_BAR_TMPFS = {}
# Pairs run on GitHub's Linux runners (dev/perf/ci-pairs.sh, PERF_HOST=ci)
# are judged on limits from their own A/A on those runners, never on this
# machine's, and the other way round.
# 1000: the same A/A, pairs 10-48: 39 valid, 8 with the password probe
# usable (0.77 to 1.08, the second largest 1.04), so the floor, 1.10.
# Provisional until about 20 usable pairs back it: a verdict on it says so.
# 500: the same A/A at 500, password probe 0.57 to 1.38, the second
# largest 1.38.
PROBE_BAR_CI_TMPFS = {"1000": 1.10, "500": 1.38}
# 1000: the A/A on the runners, fa5f1b2 against itself, pairs 10-32
# (2026-12-18): 23 valid, 11 with the save probe usable, ratios 0.35 to
# 1.23, the second largest 1.22.
# 500: the A/A at 500 (fa5f1b2 against itself, 14 pairs, 2026-12-18): 14
# valid, 13 with both probes usable; save probe 0.63 to 1.40, the second
# largest 1.37.
SAVE_PROBE_BAR_CI_TMPFS = {"1000": 1.22, "500": 1.37}
CI = os.environ.get("PERF_HOST") == "ci"
SAVE_PROBE_MIN = 2500
def rows_of(path):
    """A sampler CSV's rows; a sampler killed mid-line can leave NUL bytes."""
    with open(path, errors="replace") as f:
        return list(csv.DictReader(line.replace("\0", "") for line in f))


disk = []
for r in rows_of(DISK) if os.path.exists(DISK) else []:
    try:
        disk.append((int(r["t"]), float(r["write_ms"]), float(r["write_mbps"]), float(r["idle_pct"])))
    except (ValueError, KeyError, TypeError):
        pass
def host_rows(path):
    out = []
    for r in rows_of(path):
        try:
            out.append((int(r["t"]), float(r["total_pct"]) - float(r["vm_pct"])))
        except (ValueError, KeyError, TypeError):
            pass
    return out


host = host_rows(CPU) if os.path.exists(CPU) else []


def half(d, step):
    if not os.path.exists(os.path.join(d, "summary.md")):
        return None
    st = None
    for line in open(os.path.join(d, "driver.log"), errors="replace"):
        m = re.match(r"step users=(\d+) from=(\d+) to=(\d+)", line)
        if m:
            st = (int(m[2]), int(m[3]))
    txt = open(os.path.join(d, "summary.md"), errors="replace").read()
    if "| Visitors | Answered" not in txt:
        return None
    block = txt.split("| Visitors | Answered", 1)[1].split("\n\n", 1)[0]
    rows = []
    for line in block.splitlines()[2:]:
        c = [x.strip() for x in line.strip("|").split("|")]
        if len(c) >= 5 and c[0].isdigit():
            rows.append((c[0], (int(c[2].split("/")[1]), int(c[3].split("/")[1]), int(c[4]))))
    # A half runs the pair's one step and nothing else; one that ran more
    # (a retry without CAP_STEPS) isn't a half of this pair.
    if st is None or len(rows) != 1 or rows[0][0] != step:
        return None
    row = rows[0][1]
    # A half run on a CI runner carries its own sampler's CSV (the VM's CPU
    # steal, in the host sampler's columns): pairs ran on different runners
    # at the same time, so one CSV for all can't say which half it was.
    own = host_rows(os.path.join(d, "host-cpu.csv")) if os.path.exists(os.path.join(d, "host-cpu.csv")) else host
    s = [o for t, o in own if st[0] <= t <= st[1]]
    k = [x for x in disk if st[0] <= x[0] <= st[1]]
    hd = tuple(statistics.mean(x[i] for x in k) for i in (1, 2, 3)) if k else None
    return (statistics.mean(s) if s else None, row, driver(d), first_minute(d, st[0]), gate(d),
            syncs(d), tmpfs(d), hd)


def syncs(d):
    """(sync calls, saves, calls per save, by name) over wasp's run, or None."""
    try:
        calls = {}
        for line in open(os.path.join(d, "syncs.txt"), errors="replace"):
            c = line.split()
            if len(c) == 2 and c[1].isdigit():
                calls[c[0]] = int(c[1])
        total = calls.pop("total", sum(calls.values()))
        with open(os.path.join(d, "samples.csv")) as f:
            saves = max(int(float(r["saves"])) for r in csv.DictReader(f) if r.get("saves"))
        return (total, saves, total / saves if saves else float("nan"), calls)
    except (OSError, ValueError, KeyError):
        return None


SYNC_CALLS = ("fsync", "fdatasync", "sync_file_range")


def counted(d):
    """A counting half: (syncs, saves answered 303, syncs per save, writes
    per save, the files with the most syncs, saves per second, seconds),
    or None."""
    try:
        syncs, writes, files = 0, 0, {}
        for line in open(os.path.join(d, "syncs.txt"), errors="replace"):
            c = line.rstrip("\n").split("\t")
            if len(c) != 3 or not c[1].isdigit():
                continue
            if c[0] in SYNC_CALLS:
                syncs += int(c[1])
                files[c[2]] = files.get(c[2], 0) + int(c[1])
            else:
                writes += int(c[1])
        saves, rate, secs = 0, 0.0, None
        for line in open(os.path.join(d, "driver.log"), errors="replace"):
            f = dict(x.split("=", 1) for x in line.split() if "=" in x)
            if line.startswith("class ") and f.get("class") == "save_probe":
                saves, rate = int(f["s3xx"]), float(f["per_s"])
            m = re.match(r"step users=\d+ from=(\d+) to=(\d+)", line)
            if m:
                secs = int(m[2]) - int(m[1])
        if not saves:
            return None
        top = sorted(files.items(), key=lambda x: -x[1])[:4]
        return (syncs, saves, syncs / saves, writes / saves, top, rate, secs)
    except (OSError, ValueError, KeyError):
        return None


def tmpfs(d):
    """(largest store MB, most /dev/shm %, least available MB), or None."""
    try:
        with open(os.path.join(d, "samples.csv")) as f:
            rows = [r for r in csv.DictReader(f) if r.get("store_kb")]
        return (max(float(r["store_kb"]) for r in rows) / 1024, max(float(r["shm_used_pct"]) for r in rows),
                min(float(r["mem_avail_mb"]) for r in rows))
    except (OSError, ValueError, KeyError):
        return None


def first_minute(d, start):
    """The store's mean ms per save over the first 60 s measured, or None."""
    try:
        with open(os.path.join(d, "samples.csv")) as f:
            rows = [r for r in csv.DictReader(f) if start <= int(r["t"]) <= start + 60]
        a, b = rows[0], rows[-1]
        n = float(b["saves"]) - float(a["saves"])
        return (float(b["save_store_us"]) - float(a["save_store_us"])) / n / 1000 if n > 0 else None
    except (OSError, ValueError, KeyError, IndexError):
        return None


def cpu_of(d):
    """The CPU model the half ran on (cpu.txt, else setup.txt's first field)."""
    for name, cut in (("cpu.txt", None), ("setup.txt", ",")):
        try:
            t = open(os.path.join(d, name), errors="replace").read().strip()
            t = t.split(cut, 1)[0] if cut else t
            if t:
                return t
        except OSError:
            pass
    return "cpu n/a"


def gate(d):
    """The disk gate's line before this half (pair-run.sh), or None."""
    tag = os.path.basename(d)[len("wsl-cap-"):]
    for p in (os.path.join(d, "iogate.txt"), os.path.join(root, tag + ".iogate")):
        try:
            return open(p, errors="replace").read().strip() or None
        except OSError:
            pass
    return None


def driver(d):
    """The last step's password posts, probe and save probe (p99, p99.9 ms, per s, n, 429+503) and completed/s."""
    got, done = {}, None
    for line in open(os.path.join(d, "driver.log"), errors="replace"):
        f = dict(re.findall(r"(\w+)=(\S+)", line))
        if line.startswith("class ") and f.get("class") in ("password", "probe", "save_probe"):
            got[f["class"]] = (
                float(f["p99_ms"]),
                float(f["p999_ms"]),
                float(f["per_s"]),
                int(f["n"]),
                int(f["s429"]) + int(f["s503"]),
            )
        elif line.startswith("step "):
            done = float(f["per_s"])
    return got.get("password"), got.get("probe"), got.get("save_probe"), done


ratios, split, timeouts = {}, {}, {}
for t in sorted(glob.glob(os.path.join(root, f"{PREFIX}-*-iogate.log")) + glob.glob(os.path.join(root, f"{PREFIX}-*-invalid.log"))):
    key = os.path.basename(t)[len(f"{PREFIX}-"):].rsplit("-", 1)[0]
    timeouts.setdefault(key.split("-")[0], []).append(key)
    print(f"pair {key}: invalid, {open(t, errors='replace').read().strip()}")
for d in sorted(glob.glob(os.path.join(root, f"wsl-cap-{PREFIX}-*-main"))):
    key = os.path.basename(d)[len(f"wsl-cap-{PREFIX}-"):-len("-main")]
    if key.endswith("-sync"):
        continue
    step = key.split("-")[0]
    a, b = half(d, step), half(d[: -len("main")] + ARM, step)
    if a is None or b is None:
        continue
    (oa, ra, (pa, qa, sa, da), fa, ga, ya, ta, ha), (ob, rb, (pb, qb, sb, db), fb, gb, yb, tb, hb) = a, b
    yr = yb[2] / ya[2] if ya and yb and ya[2] else float("nan")
    ok = oa is not None and ob is not None and oa <= LIMIT and ob <= LIMIT and abs(oa - ob) <= SPREAD
    r = [rb[k] / ra[k] if ra[k] else float("nan") for k in range(3)]
    has = pa is not None and pb is not None
    pr = pb[0] / pa[0] if has and pa[0] else float("nan")
    probed = qa is not None and qb is not None and min(qa[3], qb[3]) >= PROBE_MIN
    qr = qb[0] / qa[0] if probed and qa[0] else float("nan")
    saved = sa is not None and sb is not None and min(sa[3], sb[3]) >= SAVE_PROBE_MIN
    sr = sb[0] / sa[0] if saved and sa[0] else float("nan")
    fmt = lambda o: "n/a" if o is None else f"{o:.1f}%"
    print(
        f"pair {key}: {'valid' if ok else 'discarded'}; {cpu_of(d)}; outside main {fmt(oa)}, {ARM} {fmt(ob)}; "
        f"p99 ms main {ra[0]}/{ra[1]}/{ra[2]}, {ARM} {rb[0]}/{rb[1]}/{rb[2]}; "
        f"ratio reads {r[0]:.2f}, saves {r[1]:.2f}, sign-in combined {r[2]:.2f}"
        + (f", password {pr:.2f}" if has else ", password n/a")
        + (f", probe {qr:.2f}" if probed else "")
        + (f", save probe {sr:.2f}" if saved else "")
    )
    if sa is not None and sb is not None:
        print(
            f"  save probe p99 / p99.9 ms main {sa[0]:.1f} / {sa[1]:.1f}, {ARM} {sb[0]:.1f} / {sb[1]:.1f}; "
            f"probe saves main {sa[3]} ({sa[2]:.1f}/s, {sa[4]} refused), {ARM} {sb[3]} ({sb[2]:.1f}/s, {sb[4]} refused)"
            + ("" if saved else f"; under {SAVE_PROBE_MIN} in a half, not used")
        )
    ms = lambda v: "n/a" if v is None else f"{v:.1f}"
    print(f"  first-minute store ms per save main {ms(fa)}, {ARM} {ms(fb)}")
    if ga or gb:
        print(f"  disk gate main: {ga or 'none'}; {ARM}: {gb or 'none'}")
    if ya and yb:
        by = lambda y: ", ".join(f"{k} {v}" for k, v in sorted(y[3].items()))
        print(f"  syncs per save main {ya[2]:.2f} ({ya[0]} over {ya[1]} saves: {by(ya)}), "
              f"{ARM} {yb[2]:.2f} ({yb[0]} over {yb[1]}: {by(yb)}); ratio {yr:.3f} "
              "(sign-ins mixed in, reported only)")
    if ta and tb:
        print(f"  store up to {ta[0]:.0f} / {tb[0]:.0f} MB, /dev/shm up to {ta[1]:.0f}% / {tb[1]:.0f}%, "
              f"least memory free {ta[2]:.0f} / {tb[2]:.0f} MB (main / {ARM})")
    if ha and hb:
        print(f"  host C: write ms {ha[0]:.2f} / {hb[0]:.2f}, MB/s {ha[1]:.1f} / {hb[1]:.1f}, "
              f"idle {ha[2]:.0f}% / {hb[2]:.0f}% (main / {ARM}, reported only)")
    if qa is not None and qb is not None:
        print(
            f"  probe p99 / p99.9 ms main {qa[0]:.1f} / {qa[1]:.1f}, {ARM} {qb[0]:.1f} / {qb[1]:.1f}; "
            f"probe checks main {qa[3]} ({qa[2]:.1f}/s, {qa[4]} refused), {ARM} {qb[3]} ({qb[2]:.1f}/s, {qb[4]} refused)"
            + ("" if probed else f"; under {PROBE_MIN} in a half, not used")
        )
    if has:
        print(
            f"  password p99 / p99.9 ms main {pa[0]:.1f} / {pa[1]:.1f}, {ARM} {pb[0]:.1f} / {pb[1]:.1f}; "
            f"password checks/s main {pa[2]:.1f}, {ARM} {pb[2]:.1f}; completed/s main {da:.1f}, {ARM} {db:.1f}"
        )
    elif da is not None and db is not None:
        print(f"  completed/s main {da:.1f}, {ARM} {db:.1f}")
    if ok:
        ratios.setdefault(step, []).append(r + [pr, qr, sr, yr])
        split.setdefault(step, []).append((has, probed, saved, ta is not None and tb is not None))
for step, rs in sorted(ratios.items(), key=lambda x: int(x[0])):
    med = [statistics.median(r[k] for r in rs) for k in range(3)]
    on_tmpfs = all(x[3] for x in split[step])
    if CI:
        # Runner pairs: their own limits, and only with the store on tmpfs.
        bars, save_bars = (PROBE_BAR_CI_TMPFS, SAVE_PROBE_BAR_CI_TMPFS) if on_tmpfs else ({}, {})
    else:
        bars, save_bars = (PROBE_BAR_TMPFS, SAVE_PROBE_BAR_TMPFS) if on_tmpfs else (PROBE_BAR, SAVE_PROBE_BAR)
    if all(x[1] for x in split[step]):
        pw = statistics.median(r[3] for r in rs)
        pq = statistics.median(r[4] for r in rs)
        gated = [med[0], med[1]]
        each = ", ".join(f"{r[4]:.2f}" for r in rs)
        bar = bars.get(step)
        if bar is None:
            limit = "no limit for this step yet, not gated"
        elif len(rs) < PROBE_PAIRS:
            limit = f"limit {bar:.2f} needs {PROBE_PAIRS} valid pairs, not gated"
        else:
            limit = f"limit {bar:.2f}"
            # Scaled so one bar judges all: within when pq <= bar.
            gated.append(pq * BAR / bar)
        tail = (
            f"sign-in combined {med[2]:.2f} and visitors' password {pw:.2f} (not gated), "
            f"probe {pq:.2f} (pairs {each}; {limit})"
        )
    elif all(x[0] for x in split[step]):
        pw = statistics.median(r[3] for r in rs)
        gated = [med[0], med[1], pw]
        tail = f"sign-in combined {med[2]:.2f} (not gated), password {pw:.2f}"
    else:
        gated = med
        tail = f"sign-in {med[2]:.2f} (no password split in these results)"
    saves = f"saves {med[1]:.2f}"
    if all(x[2] for x in split[step]):
        sq = statistics.median(r[5] for r in rs)
        each = ", ".join(f"{r[5]:.2f}" for r in rs)
        # The save probe judges saves in place of the visitors' own.
        gated.remove(med[1])
        sbar = save_bars.get(step)
        if sbar is None:
            slimit = "no limit for this step yet, not gated"
        elif len(rs) < PROBE_PAIRS:
            slimit = f"limit {sbar:.2f} needs {PROBE_PAIRS} valid pairs, not gated"
        else:
            slimit = f"limit {sbar:.2f}"
            gated.append(sq * BAR / sbar)
        saves = f"visitors' saves {med[1]:.2f} (not gated), save probe {sq:.2f} (pairs {each}; {slimit})"
    t = timeouts.get(step, [])
    ca = counted(os.path.join(root, f"wsl-cap-{PREFIX}-{step}-sync-main"))
    cb = counted(os.path.join(root, f"wsl-cap-{PREFIX}-{step}-sync-{ARM}"))
    if ca and cb:
        files = lambda c: ", ".join(f"{p or '?'} {n}" for p, n in c[4])
        print(f"  counting halves: syncs per save main {ca[2]:.3f} ({ca[0]} over {ca[1]} saves answered 303; {files(ca)}), "
              f"{ARM} {cb[2]:.3f} ({cb[0]} over {cb[1]}; {files(cb)}); "
              f"positioned writes per save main {ca[3]:.2f}, {ARM} {cb[3]:.2f}; "
              f"save probe main {ca[5]:.1f}/s for {ca[6]} s, {ARM} {cb[5]:.1f}/s for {cb[6]} s")
    sync_note = "; no counting halves, syncs not checked"
    if ca and cb and (ca[6] != cb[6] or abs(cb[5] - ca[5]) > 0.02 * ca[5]):
        sync_note = "; counting halves at different probe rates or lengths, not comparable: run them again"
        gated.append(float("inf"))
    elif ca and cb:
        ym = cb[2] / ca[2]
        if ym < SYNC_FLOOR:
            sync_note = f"; syncs per save {ym:.3f} of main's, under {SYNC_FLOOR}: FAIL"
            gated.append(float("inf"))
        elif ym > SYNC_FLAG:
            sync_note = f"; syncs per save {ym:.3f} of main's, over {SYNC_FLAG}: look on a real disk"
        else:
            sync_note = f"; syncs per save {ym:.3f} of main's"
    print(
        f"step {step}{' (store on tmpfs)' if on_tmpfs else ''}: {len(rs)} valid pairs"
        + (f" ({len(t)} invalid at the disk gate)" if t else "")
        + f", median ratio reads {med[0]:.2f}, {saves}, "
        f"{tail}{sync_note}; {'within' if max(gated) <= BAR else 'OVER'} {BAR:.2f}"
    )
