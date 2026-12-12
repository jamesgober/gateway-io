#!/usr/bin/env python3
"""Asks a running wasp for its numbers on the admin socket (the `status`
op) and adds one row to a CSV: the seconds given, then what the database
holds in memory (the `db_` fields). Writes the header first when the file
is new. Says nothing and adds nothing when the site does not answer.

    db-memory.py <admin socket> <seconds> <csv file>
"""
import json
import os
import socket
import sys

FIELDS = [
    "routes_cached",
    "entries_cached",
    "search_documents",
    "search_words",
    "snapshot_keys",
    "snapshot_bytes",
    "sessions",
    "session_bytes",
    "stores",
    "store_held_bytes",
    "store_write_buffer_bytes",
    "store_cache_bytes",
    "store_index_bytes",
    "store_compaction_bytes",
    "store_runs",
    "store_retired_runs",
    "ship_buffer_bytes",
    "feed_commits",
    "feed_bytes",
    "budget_bytes",
    "budget_held_bytes",
    "entry_cache_bytes",
    "route_cache_bytes",
]


def main():
    path, seconds, out = sys.argv[1], sys.argv[2], sys.argv[3]
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(10)
            s.connect(path)
            s.sendall(b'{"op":"status"}\n')
            data = b""
            while not data.endswith(b"\n"):
                chunk = s.recv(65536)
                if not chunk:
                    break
                data += chunk
        reply = json.loads(data)
        numbers = json.loads(reply["message"])
    except (OSError, ValueError, KeyError):
        return
    new = not os.path.exists(out)
    with open(out, "a") as f:
        if new:
            f.write(",".join(["seconds", "memory_kb"] + FIELDS) + "\n")
        row = [seconds, str(numbers.get("memory", 0) // 1024)]
        row += [str(numbers.get("db_" + k, 0)) for k in FIELDS]
        f.write(",".join(row) + "\n")


if __name__ == "__main__":
    main()
