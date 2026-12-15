# Sums wasp's traced sync and positioned-write calls by file, from a log
# written by `strace -f -y -qq -s 0 -e signal=none -o <log>` (one line per
# call, each file descriptor shown with its path). Prints one line per call
# and file, tab separated: call, count, path. The path keeps what follows
# wasp's own folder (`wasp/` in the work folder) and has every run of
# digits as N, so a log's segment files sum together and two runs compare
# line by line.
#
# Usage: python3 capacity-syncs.py <strace log>
import collections, re, sys

CALL = re.compile(r"^(?:\[pid\s+)?\d+\]?\s+(\w+)\((\d+)<([^>]*)>")
counts = collections.Counter()
for line in open(sys.argv[1], errors="replace"):
    # A call another thread interrupted shows up twice: once with its
    # arguments (<unfinished ...>), once as "<... name resumed>". The first
    # holds the path; the second is skipped.
    if "resumed>" in line:
        continue
    m = CALL.match(line)
    if not m:
        continue
    path = m[3]
    at = path.find("/wasp/")
    path = path[at + 6 :] if at >= 0 else path
    counts[(m[1], re.sub(r"\d+", "N", path))] += 1
for (call, path), n in sorted(counts.items(), key=lambda x: (-x[1], x[0])):
    print(f"{call}\t{n}\t{path}")
