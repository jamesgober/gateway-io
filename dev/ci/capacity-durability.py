#!/usr/bin/env python3
"""The crash test's check: every save the capacity driver saw answered 303
(its CAP_SAVE_LOG, one `<slug> <mark>` line each, marks `m<thread>x<n>`
with n rising) must be on the site after wasp was killed and started
again: each listing's page shows that listing's last acknowledged mark, or
a later one of the same thread (a save that landed but whose answer the
kill cut off). Prints what it checked and exits 1 when one is missing, or
when there was nothing to check.

    capacity-durability.py <wasp socket> <host> <save log>
"""
import http.client
import re
import socket
import sys

MARK = re.compile(r"Probe mark m(\d+)x(\d+)")


class UnixConnection(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=30)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(30)
        self.sock.connect(self.path)


def main():
    sock, host, log = sys.argv[1:4]
    last = {}
    lines = 0
    with open(log) as f:
        for line in f:
            parts = line.split()
            if len(parts) != 2:
                continue
            m = re.fullmatch(r"m(\d+)x(\d+)", parts[1])
            if not m:
                continue
            lines += 1
            seq = (int(m[1]), int(m[2]))
            if parts[0] not in last or seq[1] > last[parts[0]][1]:
                last[parts[0]] = seq
    if not last:
        print("no acknowledged saves in the log: nothing was checked")
        return 1
    missing = []
    for i, (slug, (thread, seq)) in enumerate(sorted(last.items())):
        c = UnixConnection(sock)
        # An address of its own per page, as the driver's visitors have, so
        # the site's limits per address don't answer for the check.
        c.request("GET", f"/posts/{slug}", headers={
            "Host": host, "X-Forwarded-For": f"10.252.{i >> 8}.{i & 255}", "X-Forwarded-Proto": "https"})
        r = c.getresponse()
        body = r.read().decode("utf-8", "replace")
        c.close()
        found = [(int(a), int(b)) for a, b in MARK.findall(body)]
        ok = r.status == 200 and any(t == thread and n >= seq for t, n in found)
        if not ok:
            missing.append(f"{slug}: acknowledged m{thread}x{seq}, page {r.status} shows "
                           + (", ".join(f"m{t}x{n}" for t, n in found) or "no mark"))
    print(f"{lines} acknowledged saves over {len(last)} listings; "
          f"{len(last) - len(missing)} listings hold their last acknowledged save, {len(missing)} don't")
    for m in missing[:20]:
        print("  " + m)
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
