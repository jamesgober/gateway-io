#!/usr/bin/env python3
"""Samples a capacity run every few seconds until wasp exits or the stop
file appears, one CSV row each: the time, each CPU's busy share, the CPU
wasp, the start shim and the driver used (in cores), wasp's RssAnon and
threads, the shim's RssAnon, and the database's commit numbers from the
admin socket (`db_commits` and the rest, counted since wasp started).

    capacity-sample.py <admin socket> <wasp pid> <shim pid> <driver pid> <csv> <stop file>
"""
import json
import os
import socket
import sys
import time

EVERY = 5
TICK = os.sysconf("SC_CLK_TCK")
COMMIT = [
    "commits",
    "commit_us_total",
    "commit_us_max",
    "commits_over_10ms",
    "commits_over_100ms",
    "commits_over_1s",
    "sessions",
    "routes_cached",
]


def cpus():
    """Per CPU: (busy, total) jiffies."""
    out = []
    with open("/proc/stat") as f:
        for line in f:
            if line.startswith("cpu") and line[3].isdigit():
                v = [int(x) for x in line.split()[1:9]]
                idle = v[3] + v[4]
                out.append((sum(v) - idle, sum(v)))
    return out


def proc_cpu(pid):
    """utime + stime of a process, in seconds; None when it is gone."""
    try:
        with open(f"/proc/{pid}/stat") as f:
            rest = f.read().rsplit(")", 1)[1].split()
        return (int(rest[11]) + int(rest[12])) / TICK
    except (OSError, IndexError, ValueError):
        return None


def status_field(pid, key):
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith(key + ":"):
                    return int(line.split()[1])
    except (OSError, ValueError):
        pass
    return 0


def db(path):
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(5)
            s.connect(path)
            s.sendall(b'{"op":"status"}\n')
            data = b""
            while not data.endswith(b"\n"):
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
        numbers = json.loads(json.loads(data)["message"])
        return [numbers.get("db_" + k, "") for k in COMMIT]
    except (OSError, ValueError, KeyError):
        return [""] * len(COMMIT)


def main():
    sock, wasp, shim, driver, out, stop = sys.argv[1:7]
    pids = [wasp, shim, driver]
    last_cpu, last_proc, last_t = cpus(), [proc_cpu(p) for p in pids], time.time()
    with open(out, "w") as f:
        f.write(
            ",".join(
                ["t", "cpu_each_pct", "cpu_busy_pct", "wasp_cores", "shim_cores", "driver_cores",
                 "wasp_anon_kb", "wasp_threads", "shim_anon_kb"] + ["db_" + k for k in COMMIT]
            )
            + "\n"
        )
        while os.path.exists(f"/proc/{wasp}") and not os.path.exists(stop):
            time.sleep(EVERY)
            now_cpu, now_proc, now_t = cpus(), [proc_cpu(p) for p in pids], time.time()
            each = []
            busy = total = 0
            for (b1, t1), (b0, t0) in zip(now_cpu, last_cpu):
                d = max(t1 - t0, 1)
                each.append(round(100 * (b1 - b0) / d))
                busy += b1 - b0
                total += d
            secs = max(now_t - last_t, 0.001)
            cores = [
                "" if a is None or b is None else f"{(a - b) / secs:.2f}"
                for a, b in zip(now_proc, last_proc)
            ]
            row = [f"{now_t:.0f}", ";".join(map(str, each)), str(round(100 * busy / max(total, 1)))]
            row += cores
            row += [str(status_field(wasp, "RssAnon")), str(status_field(wasp, "Threads")),
                    str(status_field(shim, "RssAnon") if shim != "0" else 0)]
            row += [str(v) for v in db(sock)]
            f.write(",".join(row) + "\n")
            f.flush()
            last_cpu, last_proc, last_t = now_cpu, now_proc, now_t


if __name__ == "__main__":
    main()
