# Judges paired capacity runs: folders wsl-cap-<prefix>-<step>-<i>-main and
# wsl-cap-<prefix>-<step>-<i>-<arm> under <results dir>. A pair is valid when
# both halves' host CPU outside WSL (mean over the step, from the sampler's
# CSV) is at most 25% and the halves differ by at most 5 points. Prints each
# pair's p99 ratios (arm over main) and the median over valid pairs per step,
# against the 1.10 bar.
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
    return (statistics.mean(s) if s else None, row)


ratios = {}
for d in sorted(glob.glob(os.path.join(root, f"wsl-cap-{PREFIX}-*-main"))):
    key = os.path.basename(d)[len(f"wsl-cap-{PREFIX}-"):-len("-main")]
    step = key.split("-")[0]
    a, b = half(d), half(d[: -len("main")] + ARM)
    if a is None or b is None:
        continue
    (oa, ra), (ob, rb) = a, b
    ok = oa is not None and ob is not None and oa <= LIMIT and ob <= LIMIT and abs(oa - ob) <= SPREAD
    r = [rb[k] / ra[k] if ra[k] else float("nan") for k in range(3)]
    fmt = lambda o: "n/a" if o is None else f"{o:.1f}%"
    print(
        f"pair {key}: {'valid' if ok else 'discarded'}; outside main {fmt(oa)}, {ARM} {fmt(ob)}; "
        f"p99 ms main {ra[0]}/{ra[1]}/{ra[2]}, {ARM} {rb[0]}/{rb[1]}/{rb[2]}; "
        f"ratio reads {r[0]:.2f}, saves {r[1]:.2f}, sign-in {r[2]:.2f}"
    )
    if ok:
        ratios.setdefault(step, []).append(r)
for step, rs in sorted(ratios.items(), key=lambda x: int(x[0])):
    med = [statistics.median(r[k] for r in rs) for k in range(3)]
    print(
        f"step {step}: {len(rs)} valid pairs, median ratio reads {med[0]:.2f}, saves {med[1]:.2f}, "
        f"sign-in {med[2]:.2f}; {'within' if max(med) <= BAR else 'OVER'} {BAR:.2f}"
    )
