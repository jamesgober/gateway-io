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
# Each half also shows the disk gate's wait before it (<half>.iogate, from
# pair-run.sh) and the store's mean ms per save over its first measured
# minute (from samples.csv). A pair stopped at the disk gate
# (<prefix>-<step>-<n>-iogate.log) is invalid and counted as such.
#
# Usage: python pair-judge.py <results dir> <prefix> <arm> <host CPU csv>
import csv, glob, os, re, statistics, sys

root, PREFIX, ARM, CPU = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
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
SAVE_PROBE_MIN = 2500
host = []
if os.path.exists(CPU):
    with open(CPU) as f:
        for r in csv.DictReader(f):
            try:
                host.append((int(r["t"]), float(r["total_pct"]) - float(r["vm_pct"])))
            except (ValueError, KeyError, TypeError):
                pass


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
    s = [o for t, o in host if st[0] <= t <= st[1]]
    return (statistics.mean(s) if s else None, row, driver(d), first_minute(d, st[0]), gate(d))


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


def gate(d):
    """The disk gate's line before this half (pair-run.sh), or None."""
    tag = os.path.basename(d)[len("wsl-cap-"):]
    try:
        return open(os.path.join(root, tag + ".iogate"), errors="replace").read().strip() or None
    except OSError:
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
for t in sorted(glob.glob(os.path.join(root, f"{PREFIX}-*-iogate.log"))):
    key = os.path.basename(t)[len(f"{PREFIX}-"):-len("-iogate.log")]
    timeouts.setdefault(key.split("-")[0], []).append(key)
    print(f"pair {key}: invalid, {open(t, errors='replace').read().strip()}")
for d in sorted(glob.glob(os.path.join(root, f"wsl-cap-{PREFIX}-*-main"))):
    key = os.path.basename(d)[len(f"wsl-cap-{PREFIX}-"):-len("-main")]
    step = key.split("-")[0]
    a, b = half(d, step), half(d[: -len("main")] + ARM, step)
    if a is None or b is None:
        continue
    (oa, ra, (pa, qa, sa, da), fa, ga), (ob, rb, (pb, qb, sb, db), fb, gb) = a, b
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
        f"pair {key}: {'valid' if ok else 'discarded'}; outside main {fmt(oa)}, {ARM} {fmt(ob)}; "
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
        ratios.setdefault(step, []).append(r + [pr, qr, sr])
        split.setdefault(step, []).append((has, probed, saved))
for step, rs in sorted(ratios.items(), key=lambda x: int(x[0])):
    med = [statistics.median(r[k] for r in rs) for k in range(3)]
    if all(p for _, p, _ in split[step]):
        pw = statistics.median(r[3] for r in rs)
        pq = statistics.median(r[4] for r in rs)
        gated = [med[0], med[1]]
        each = ", ".join(f"{r[4]:.2f}" for r in rs)
        bar = PROBE_BAR.get(step)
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
    elif all(h for h, _, _ in split[step]):
        pw = statistics.median(r[3] for r in rs)
        gated = [med[0], med[1], pw]
        tail = f"sign-in combined {med[2]:.2f} (not gated), password {pw:.2f}"
    else:
        gated = med
        tail = f"sign-in {med[2]:.2f} (no password split in these results)"
    saves = f"saves {med[1]:.2f}"
    if all(v for _, _, v in split[step]):
        sq = statistics.median(r[5] for r in rs)
        each = ", ".join(f"{r[5]:.2f}" for r in rs)
        # The save probe judges saves in place of the visitors' own.
        gated.remove(med[1])
        sbar = SAVE_PROBE_BAR.get(step)
        if sbar is None:
            slimit = "no limit for this step yet, not gated"
        elif len(rs) < PROBE_PAIRS:
            slimit = f"limit {sbar:.2f} needs {PROBE_PAIRS} valid pairs, not gated"
        else:
            slimit = f"limit {sbar:.2f}"
            gated.append(sq * BAR / sbar)
        saves = f"visitors' saves {med[1]:.2f} (not gated), save probe {sq:.2f} (pairs {each}; {slimit})"
    t = timeouts.get(step, [])
    print(
        f"step {step}: {len(rs)} valid pairs"
        + (f" ({len(t)} invalid at the disk gate)" if t else "")
        + f", median ratio reads {med[0]:.2f}, {saves}, "
        f"{tail}; {'within' if max(gated) <= BAR else 'OVER'} {BAR:.2f}"
    )
