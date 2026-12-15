# Judges paired capacity runs: folders wsl-cap-<prefix>-<step>-<i>-main and
# wsl-cap-<prefix>-<step>-<i>-<arm> under <results dir>. A pair is valid when
# both halves' host CPU outside WSL (mean over the step, from the sampler's
# CSV) is at most 25% and the halves differ by at most 5 points. Prints each
# pair's p99 ratios (arm over main) and the median over valid pairs per step.
#
# The check, fixed before any run that uses it: a step passes when the median
# ratio over its valid pairs is at most 1.10 for reads, saves and password
# checks (the sign-in form post, which hashes). The combined sign-in p99
# (page loads and the post together, the check before 2026-12-15), the
# password check's p99.9, and each half's completed requests and password
# checks per second are printed next to it and not gated. Results from a
# driver without the split show n/a for the password check, and are judged
# on the combined sign-in as before.
#
# Usage: python pair-judge.py <results dir> <prefix> <arm> <host CPU csv>
import csv, glob, os, re, statistics, sys

root, PREFIX, ARM, CPU = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
LIMIT, SPREAD, BAR = 25.0, 5.0, 1.10
host = []
if os.path.exists(CPU):
    with open(CPU) as f:
        for r in csv.DictReader(f):
            try:
                host.append((int(r["t"]), float(r["total_pct"]) - float(r["vm_pct"])))
            except (ValueError, KeyError, TypeError):
                pass


def half(d):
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
    row = None
    for line in block.splitlines()[2:]:
        c = [x.strip() for x in line.strip("|").split("|")]
        if len(c) >= 5 and c[0].isdigit():
            row = (int(c[2].split("/")[1]), int(c[3].split("/")[1]), int(c[4]))
    if st is None or row is None:
        return None
    s = [o for t, o in host if st[0] <= t <= st[1]]
    return (statistics.mean(s) if s else None, row, driver(d))


def driver(d):
    """The last step's password check (p99, p99.9 ms, per s) and completed requests per s."""
    pw, done = None, None
    for line in open(os.path.join(d, "driver.log"), errors="replace"):
        f = dict(re.findall(r"(\w+)=(\S+)", line))
        if line.startswith("class ") and f.get("class") == "password":
            pw = (float(f["p99_ms"]), float(f["p999_ms"]), float(f["per_s"]))
        elif line.startswith("step "):
            done = float(f["per_s"])
    return pw, done


ratios, split = {}, {}
for d in sorted(glob.glob(os.path.join(root, f"wsl-cap-{PREFIX}-*-main"))):
    key = os.path.basename(d)[len(f"wsl-cap-{PREFIX}-"):-len("-main")]
    step = key.split("-")[0]
    a, b = half(d), half(d[: -len("main")] + ARM)
    if a is None or b is None:
        continue
    (oa, ra, (pa, da)), (ob, rb, (pb, db)) = a, b
    ok = oa is not None and ob is not None and oa <= LIMIT and ob <= LIMIT and abs(oa - ob) <= SPREAD
    r = [rb[k] / ra[k] if ra[k] else float("nan") for k in range(3)]
    has = pa is not None and pb is not None
    pr = pb[0] / pa[0] if has and pa[0] else float("nan")
    fmt = lambda o: "n/a" if o is None else f"{o:.1f}%"
    print(
        f"pair {key}: {'valid' if ok else 'discarded'}; outside main {fmt(oa)}, {ARM} {fmt(ob)}; "
        f"p99 ms main {ra[0]}/{ra[1]}/{ra[2]}, {ARM} {rb[0]}/{rb[1]}/{rb[2]}; "
        f"ratio reads {r[0]:.2f}, saves {r[1]:.2f}, sign-in combined {r[2]:.2f}"
        + (f", password {pr:.2f}" if has else ", password n/a")
    )
    if has:
        print(
            f"  password p99 / p99.9 ms main {pa[0]:.1f} / {pa[1]:.1f}, {ARM} {pb[0]:.1f} / {pb[1]:.1f}; "
            f"password checks/s main {pa[2]:.1f}, {ARM} {pb[2]:.1f}; completed/s main {da:.1f}, {ARM} {db:.1f}"
        )
    elif da is not None and db is not None:
        print(f"  completed/s main {da:.1f}, {ARM} {db:.1f}")
    if ok:
        ratios.setdefault(step, []).append(r + [pr])
        split.setdefault(step, []).append(has)
for step, rs in sorted(ratios.items(), key=lambda x: int(x[0])):
    med = [statistics.median(r[k] for r in rs) for k in range(3)]
    if all(split[step]):
        pw = statistics.median(r[3] for r in rs)
        gated = [med[0], med[1], pw]
        tail = f"sign-in combined {med[2]:.2f} (not gated), password {pw:.2f}"
    else:
        gated = med
        tail = f"sign-in {med[2]:.2f} (no password split in these results)"
    print(
        f"step {step}: {len(rs)} valid pairs, median ratio reads {med[0]:.2f}, saves {med[1]:.2f}, "
        f"{tail}; {'within' if max(gated) <= BAR else 'OVER'} {BAR:.2f}"
    )
