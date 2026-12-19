#!/usr/bin/env python3
"""Samples a capacity run every few seconds until wasp exits or the stop
file appears, one CSV row each: the time, each CPU's busy share, the CPU
wasp, the start shim and the driver used (in cores), wasp's RssAnon and
threads, the shim's RssAnon, wasp's status counters from the admin socket
(where saves wait, publishes, password hashing), its writes to storage,
and the machine's disk state: dirty and writeback memory (/proc/meminfo)
and io pressure (/proc/pressure/io, the share of time some task waited on
storage over the last 10 s, and the total in microseconds).

With a store folder it also records the store's size, /dev/shm's use and
the machine's available memory; with a guard file too, it stops the run
when /dev/shm passes 75% or available memory drops under 8 GB (a work
folder on tmpfs): the driver is killed and the reading written there.

    capacity-sample.py <admin socket> <wasp pid> <shim pid> <driver pid> <csv> <stop file> [<store folder> [<guard file>]]
"""
import json
import os
import signal
import socket
import sys
import time

EVERY = 5
TICK = os.sysconf("SC_CLK_TCK")
# From the admin socket's status line, counted since wasp started: the
# database's sessions and cached routes, where saves wait (the writer's
# lock, the store, going live), the publishes and the saves they took, and
# the password hashing limit with the checks answered busy, and the store's
# runs, compaction and write buffer.
STATUS = [
    "db_sessions",
    "db_routes_cached",
    "saves",
    "save_lock_wait_us",
    "save_store_us",
    "save_live_us",
    "save_live_us_max",
    "publishes",
    "publish_us",
    "publish_built_us",
    "publish_saves",
    # Each publish by part (builds that report them).
    "publish_writer_us",
    "publish_copy_us",
    "publish_index_us",
    "publish_index_whole",
    "publish_swap_us",
    "publish_after_us",
    "publish_entries",
    "publish_words",
    "publish_us_max",
    "hash_limit",
    "hash_busy_total",
    # The store's own state: its sorted runs (and those retired, waiting to
    # go), a running compaction's buffers and the write buffer, to line up
    # flushes and compactions with the time saves take.
    "db_store_runs",
    "db_store_retired_runs",
    "db_store_compaction_bytes",
    "db_store_write_buffer_bytes",
    # The slow routes on the gateway's threads (builds that report them):
    # password checks and saves, how many, how long they waited for a
    # thread and how long they ran (mean and p99).
    "slow_cpu_jobs",
    "slow_cpu_wait_us",
    "slow_cpu_wait_p99_us",
    "slow_cpu_run_us",
    "slow_cpu_run_p99_us",
    "slow_io_jobs",
    "slow_io_wait_us",
    "slow_io_wait_p99_us",
    "slow_io_run_us",
    "slow_io_run_p99_us",
]
# From /proc/<wasp>/io: bytes written to storage and write calls made.
IO = ["write_bytes", "syscw"]
# The machine's disk state, for every process on it, not only wasp's.
DISK = ["vm_dirty_kb", "vm_writeback_kb", "io_some_avg10", "io_some_us"]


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


def thread_cpu(pid):
    """utime + stime in seconds of each of wasp's threads still running,
    by name with a trailing -<n> taken off (gateway-cpu-<n> counts as
    gateway-cpu), counted since each started."""
    out = {}
    try:
        tids = os.listdir(f"/proc/{pid}/task")
    except OSError:
        return out
    for tid in tids:
        try:
            with open(f"/proc/{pid}/task/{tid}/stat") as f:
                raw = f.read()
            name = raw[raw.index("(") + 1:raw.rindex(")")]
            rest = raw.rsplit(")", 1)[1].split()
        except (OSError, ValueError, IndexError):
            continue
        head, _, tail = name.rpartition("-")
        pool = head if head and tail.isdigit() else name
        out[pool] = out.get(pool, 0.0) + (int(rest[11]) + int(rest[12])) / TICK
    return out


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
        return [numbers.get(k, "") for k in STATUS]
    except (OSError, ValueError, KeyError):
        return [""] * len(STATUS)


def io(pid):
    try:
        with open(f"/proc/{pid}/io") as f:
            got = dict(line.split(": ", 1) for line in f.read().splitlines() if ": " in line)
        return [got.get(k, "").strip() for k in IO]
    except OSError:
        return [""] * len(IO)


def disk():
    got = {}
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                k, _, v = line.partition(":")
                if k in ("Dirty", "Writeback"):
                    got[k] = v.split()[0]
    except OSError:
        pass
    some = ["", ""]
    try:
        with open("/proc/pressure/io") as f:
            for line in f:
                if line.startswith("some "):
                    fields = dict(x.split("=", 1) for x in line.split()[1:])
                    some = [fields.get("avg10", ""), fields.get("total", "")]
    except OSError:
        pass
    return [got.get("Dirty", ""), got.get("Writeback", "")] + some


SHM_LIMIT_PCT = 75
MEM_FLOOR_MB = 8192


def store_kb(path):
    total = 0
    for root, _, files in os.walk(path):
        for name in files:
            try:
                total += os.stat(os.path.join(root, name)).st_blocks * 512
            except OSError:
                pass
    return total // 1024


def memory():
    """/dev/shm's use in % and the machine's available memory in MB."""
    try:
        st = os.statvfs("/dev/shm")
        shm = 100 * (st.f_blocks - st.f_bfree) / max(st.f_blocks, 1)
    except OSError:
        shm = 0.0
    avail = 0
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemAvailable:"):
                    avail = int(line.split()[1]) // 1024
    except (OSError, ValueError):
        pass
    return shm, avail


def main():
    sock, wasp, shim, driver, out, stop = sys.argv[1:7]
    store = sys.argv[7] if len(sys.argv) > 7 and sys.argv[7] else None
    guard = sys.argv[8] if len(sys.argv) > 8 and sys.argv[8] else None
    tripped = False
    pids = [wasp, shim, driver]
    last_cpu, last_proc, last_t = cpus(), [proc_cpu(p) for p in pids], time.time()
    with open(out, "w") as f:
        f.write(
            ",".join(
                ["t", "cpu_each_pct", "cpu_busy_pct", "wasp_cores", "shim_cores", "driver_cores",
                 "wasp_anon_kb", "wasp_threads", "shim_anon_kb"] + STATUS + ["wasp_" + k for k in IO] + DISK
                + (["store_kb", "shm_used_pct", "mem_avail_mb"] if store else [])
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
            row += io(wasp)
            row += disk()
            if store:
                shm, avail = memory()
                row += [str(store_kb(store)), f"{shm:.1f}", str(avail)]
                if guard and not tripped and (shm > SHM_LIMIT_PCT or avail < MEM_FLOOR_MB):
                    tripped = True
                    with open(guard, "w") as g:
                        g.write(f"/dev/shm {shm:.1f}% used, {avail} MB available (limits {SHM_LIMIT_PCT}%, {MEM_FLOOR_MB} MB)\n")
                    try:
                        os.kill(int(driver), signal.SIGKILL)
                    except (OSError, ValueError):
                        pass
            f.write(",".join(row) + "\n")
            f.flush()
            # Each thread group's CPU so far, kept whole each time so the
            # last reading before wasp stops is there.
            pools = thread_cpu(wasp)
            if pools:
                with open(out + ".threads", "w") as t:
                    for k in sorted(pools):
                        t.write(f"{k} {pools[k]:.2f}\n")
            last_cpu, last_proc, last_t = now_cpu, now_proc, now_t


if __name__ == "__main__":
    main()
