#!/usr/bin/env bash
# A long soak of the static bundle with the first site's settings (nex-db
# accounts and content, the messenger on, backups every 15 minutes), run as on the
# host: the start shim on PORT, wasp behind it on its Unix socket. The soak
# driver sends guest traffic from many visitors and keeps members signed in
# and chatting, and two slow readers ask for a large file and wait before
# reading it. Every minute it records wasp's and the shim's memory, open
# files and threads; at the end soak-check.py fails the run on growth, an
# error line, or a request that went wrong.
#
# Memory is recorded split as the kernel counts it (/proc/<pid>/status):
# RssAnon is the process's own (heap, stacks), RssFile is pages of files it
# has mapped, which the kernel can take back, and RssShmem is shared memory.
# Only RssAnon growth fails the run (for wasp on a glibc build, the heap's
# bytes in use instead: see malloc_stats below). The shim also writes its JavaScript
# heap every minute (shim-memory.csv, from shim-memory.js), and the largest
# mappings of both processes are kept at minute 15 and at the end
# (maps-*.txt). What the database holds in memory, by structure, comes
# from wasp's admin socket every minute (db-memory.csv).
#
# Backups run every 15 minutes under the load, and wasp logs at info so
# each "backup made" line (with how long writes waited) is there:
# soak-check.py compares the driver's windows during a backup with the
# rest. The samples also hold the runner's CPU busy and steal share and its
# load, to tell a noisy runner from a slow site.
#
# With SOAK_DEVICES=1 the database is made ready for devices (`wasp db
# devices`, with the site stopped) and SOAK_BOUND_COUNT more accounts (300)
# keep sessions bound to a key of their own, proving every four minutes,
# each proof replacing the session's token. The bundle and the driver must
# both be built with the `devices` feature.
#
# Usage: dev/ci/soak-linux.sh <bundle folder> <soak driver binary> <seconds> <output folder>
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
BUNDLE="$(cd "${1:?the bundle folder}" && pwd)"
DRIVER="$(realpath "${2:?the soak driver}")"
SECONDS_TO_RUN="${3:?how long, in seconds}"
OUT="$(mkdir -p "${4:?an output folder}" && cd "$4" && pwd)"
WORK="$(mktemp -d)"
APP="$WORK/wasp"
LOG="$OUT/wasp.log"
HOST=soak.test

secret() { head -c 18 /dev/urandom | base64 | tr -d '/+='; }

cd "$WORK"
tar -xzf "$BUNDLE"/*.tar.gz
mv wasp-*-x86_64-linux-musl wasp
cd "$APP"
cp wasp.conf.example wasp.conf
sed -i "s|^hosts = .*|hosts = [\"$HOST\"]|; s|^admin = .*|admin = \"admin@$HOST\"|; s|^level = \"warn\"|level = \"info\"|" wasp.conf
grep -q '^level = "info"' wasp.conf || { echo "the example's log level line moved" >&2; exit 1; }
cat >>wasp.conf <<EOF

[chat]
enabled = true

[backup]
path = "$WORK/backups"
every = "15m"
EOF
# A long run lets a session lapse 20 minutes after its last use. Members
# sign in and out all run and an ended session stays until it would have
# expired, so with the default (7 days) the sessions held grow with every
# sign-in and wasp's heap grows with them. Lapsing, they level off within
# the first hour, and the long-run check judges a heap that should be flat.
if [ "$SECONDS_TO_RUN" -ge 14400 ]; then
    printf '\n[auth.session]\nidle = "20m"\n' >>wasp.conf
fi
chmod 600 wasp.conf
for i in 1 2 3 4; do echo "soak-$i@$HOST $(secret)"; done >members.txt
# A file for the slow readers, 250,000 bytes: more than the socket buffers
# hold, so part of a reply is still queued in wasp while they wait, but
# less than the buffers plus wasp's output queue (256 KiB), so all of it is
# handed over at once. A reply that size is the one a server's idle timer
# can cut short while the reader waits.
head -c 187500 /dev/urandom | base64 -w0 >themes/default/static/soak-large.txt
LARGE_BYTES="$(wc -c <themes/default/static/soak-large.txt)"
# A big file, over 4 MiB: sent in parts, whose later parts web-net reads on
# its reader threads after a slow read. Two readers fetch it whole and in
# ranges from its back half all run long, and the driver checks every byte
# against this copy.
head -c 4300000 /dev/urandom >themes/default/static/soak-big.bin
echo "big file: $(wc -c <themes/default/static/soak-big.bin) bytes"

PID=
# SOAK_MALLOC_ARENA_MAX, when set, replaces the cap app.js puts on glibc's
# malloc arenas in wasp (2), to tell allocator retention apart.
if [ -n "${SOAK_MALLOC_ARENA_MAX:-}" ]; then
    export MALLOC_ARENA_MAX="$SOAK_MALLOC_ARENA_MAX"
fi
start() {
    # NODE_OPTIONS as `wasp install` registers it on cPanel.
    (cd "$APP" && exec env PORT=3000 NODE_OPTIONS="--max-old-space-size=64 --max-semi-space-size=8" SOAK_SHIM_MEMORY="$OUT/shim-memory.csv" "$@" \
        node -r "$here/shim-memory.js" app.js) </dev/null >>"$LOG" 2>&1 &
    PID=$!
    local i
    for i in $(seq 1 120); do
        code="$(curl -s -o /dev/null -w '%{http_code}' -H "Host: $HOST" -H "X-Forwarded-For: 192.0.2.1" -H "X-Forwarded-Proto: https" http://127.0.0.1:3000/ready || true)"
        [ "$code" = 200 ] && return 0
        sleep 0.5
    done
    echo "not ready" >&2
    tail -n 40 "$LOG" >&2
    exit 1
}
stop() {
    kill -TERM "$PID"
    local code=0
    wait "$PID" || code=$?
    echo "stopped with $code"
    [ "$code" = 0 ]
}

# The first start makes the admin account, as on the host; the members'
# accounts are made with the site stopped.
start WASP_ADMIN_PASSWORD="$(secret)"
stop
"$DRIVER" seed data/nex members.txt
BOUND_ENV=()
if [ "${SOAK_DEVICES:-}" = 1 ]; then
    for i in $(seq 1 "${SOAK_BOUND_COUNT:-300}"); do echo "bound-$i@$HOST $(secret)"; done >bound.txt
    "$DRIVER" seed data/nex bound.txt >/dev/null
    echo "$(wc -l <bound.txt) accounts for sessions bound to devices"
    ./wasp db devices </dev/null
    BOUND_ENV=(SOAK_BOUND="$APP/bound.txt")
fi

start
WASP_PID="$(pgrep -P "$PID" -x wasp)"
echo "shim $PID, wasp $WASP_PID"
got="$(curl -s -o /dev/null -w '%{http_code} %{size_download}' -H "Host: $HOST" -H "X-Forwarded-For: 192.0.2.1" -H "X-Forwarded-Proto: https" http://127.0.0.1:3000/theme/soak-large.txt)"
[ "$got" = "200 $LARGE_BYTES" ] || { echo "the large file is not served whole: $got, $LARGE_BYTES bytes on disk" >&2; exit 1; }
got="$(curl -s -o /dev/null -w '%{http_code} %{size_download}' -H "Host: $HOST" -H "X-Forwarded-For: 192.0.2.1" -H "X-Forwarded-Proto: https" -r 3000000-3999999 http://127.0.0.1:3000/theme/soak-big.bin)"
[ "$got" = "206 1000000" ] || { echo "a range of the big file is not served: $got" >&2; exit 1; }

# A field of /proc/<pid>/status in KiB (or a count), 0 when it is gone.
field() {
    awk -v k="$2:" '$1 == k {print $2; found = 1} END {if (!found) print 0}' "/proc/$1/status" 2>/dev/null || echo 0
}
# The largest mappings of a process by resident size, with the totals.
maps() {
    local pid="$1" file="$2"
    {
        echo "== /proc/$pid/smaps_rollup"
        cat "/proc/$pid/smaps_rollup" 2>/dev/null || true
        echo "== largest mappings (Rss KiB, Anonymous KiB, name)"
        awk '/^[0-9a-f]+-[0-9a-f]+ / {name = ($6 == "" ? "[anon]" : $6)}
             /^Rss:/ {rss[name] += $2}
             /^Anonymous:/ {anon[name] += $2}
             END {for (n in rss) printf "%10d %10d %s\n", rss[n], anon[n], n}' "/proc/$pid/smaps" 2>/dev/null |
            sort -rn | head -25 || true
    } >"$file"
}
# The runner's CPU since the last call into CPU_SHARE, as "busy,steal" in
# percent of all CPU time (/proc/stat: user nice system idle iowait irq
# softirq steal). Called in the sampler itself, not in $( ), so CPU_LAST
# keeps.
CPU_LAST=
CPU_SHARE="0,0"
cpu() {
    local now total idle steal
    now="$(awk '/^cpu / {print $2+$3+$4+$5+$6+$7+$8+$9, $5+$6, $9; exit}' /proc/stat)"
    if [ -n "$CPU_LAST" ]; then
        # shellcheck disable=SC2086
        set -- $now $CPU_LAST
        total=$(($1 - $4))
        idle=$(($2 - $5))
        steal=$(($3 - $6))
        [ "$total" -gt 0 ] || total=1
        CPU_SHARE="$((100 * (total - idle) / total)),$((100 * steal / total))"
    fi
    CPU_LAST="$now"
}
# SOAK_MALLOC_STATS, set on a glibc build, has glibc print its own account
# of wasp's heap (malloc_stats: per arena, the bytes taken from the system
# and the bytes in use) three times in minutes 60 to 70 and three times in
# the last 20 minutes, clear of the 15-minute backups, then once the
# traffic ends and after the quiet. The difference is memory freed but kept
# by the allocator, which glibc grows in steps of a few MiB at any time, so
# on glibc soak-check.py judges the bytes in use (less the database's
# bounded memory, read from the admin socket around it) instead of
# RssAnon. gdb stops wasp for about 150 ms to ask. It also asks once more
# 2 minutes before the end: the heap is flat by the last 20 minutes, so a
# leak shows as a rise from the three late readings to that one.
STATS_AT="3720:62min 3960:66min 4200:70min"
# A run of 4 hours or more (the weekly long soak) also asks three times
# just after 3 hours, clear of the backups at 3:00 and 3:15.
if [ "$SECONDS_TO_RUN" -ge 14400 ]; then
    STATS_AT="$STATS_AT 10980:3h-1 11100:3h-2 11220:3h-3"
fi
STATS_AT="$STATS_AT $((SECONDS_TO_RUN - 1080)):late-1 $((SECONDS_TO_RUN - 720)):late-2 $((SECONDS_TO_RUN - 360)):late-3 $((SECONDS_TO_RUN - 120)):late-4"
# Each point is STATS_READINGS readings a few seconds apart. Each reading
# asks the database for its numbers just before and just after gdb has
# glibc count: wasp is stopped while gdb asks, so the database's bounded
# memory can only move in the moments around it, and soak-check.py uses the
# readings where the two agree, taking the median.
STATS_READINGS=3
malloc_stats() {
    [ -n "${SOAK_MALLOC_STATS:-}" ] || return 0
    local i mark
    for i in $(seq 1 "$STATS_READINGS"); do
        mark="soak: malloc_stats $1.$i $(date +%s)"
        echo "$mark" >>"$LOG"
        python3 "$here/db-memory.py" "$APP/run/admin.sock" "$1.$i.before" "$OUT/db-memory-stats.csv" || true
        sudo -n gdb -p "$WASP_PID" -batch -nx -ex 'call (void) malloc_stats()' >"$OUT/gdb-$1.$i.txt" 2>&1 || true
        python3 "$here/db-memory.py" "$APP/run/admin.sock" "$1.$i.after" "$OUT/db-memory-stats.csv" || true
        sleep 1
        awk -v m="$mark" 'f && /^(Arena [0-9]+:|system bytes|in use bytes|Total|max mmap)/; $0 == m {f = 1}' "$LOG" >"$OUT/malloc-stats-$1.$i.txt"
        [ "$i" = "$STATS_READINGS" ] || sleep 4
    done
}
sample() {
    local t0 now taken= pending="$STATS_AT" next
    t0="$(date +%s)"
    echo "seconds,wasp_rss_kb,wasp_anon_kb,wasp_file_kb,wasp_shmem_kb,wasp_fds,wasp_threads,shim_rss_kb,shim_anon_kb,shim_file_kb,shim_shmem_kb,shim_fds,data_kb,cpu_busy_pct,cpu_steal_pct,load1" >"$OUT/samples.csv"
    while kill -0 "$WASP_PID" 2>/dev/null; do
        now="$(date +%s)"
        cpu
        printf '%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n' \
            "$((now - t0))" \
            "$(field "$WASP_PID" VmRSS)" \
            "$(field "$WASP_PID" RssAnon)" \
            "$(field "$WASP_PID" RssFile)" \
            "$(field "$WASP_PID" RssShmem)" \
            "$(ls "/proc/$WASP_PID/fd" 2>/dev/null | wc -l)" \
            "$(field "$WASP_PID" Threads)" \
            "$(field "$PID" VmRSS)" \
            "$(field "$PID" RssAnon)" \
            "$(field "$PID" RssFile)" \
            "$(field "$PID" RssShmem)" \
            "$(ls "/proc/$PID/fd" 2>/dev/null | wc -l)" \
            "$(du -sk "$APP/data" 2>/dev/null | cut -f1)" \
            "$CPU_SHARE" \
            "$(cut -d' ' -f1 /proc/loadavg)" >>"$OUT/samples.csv"
        python3 "$here/db-memory.py" "$APP/run/admin.sock" "$((now - t0))" "$OUT/db-memory.csv" || true
        if [ -z "$taken" ] && [ "$((now - t0))" -ge 900 ]; then
            maps "$WASP_PID" "$OUT/maps-wasp-15min.txt"
            maps "$PID" "$OUT/maps-shim-15min.txt"
            taken=1
        fi
        while [ -n "$pending" ] && [ "$((now - t0))" -ge "${pending%%:*}" ]; do
            next="${pending%% *}"
            malloc_stats "${next#*:}"
            if [ "$next" = "$pending" ]; then pending=; else pending="${pending#* }"; fi
        done
        sleep 60
    done
}
sample &
SAMPLER=$!

driver_code=0
# When the driver began (ns since 1970): its windows count from here.
date +%s%N >"$OUT/driver-start.txt"
env "${BOUND_ENV[@]}" SOAK_HOST="$HOST" SOAK_FORWARDED=1 SOAK_MEMBERS="$APP/members.txt" \
    SOAK_SLOW_PATH=/theme/soak-large.txt SOAK_SLOW_SOCKET="$APP/run/wasp.sock" \
    SOAK_BIG_PATH=/theme/soak-big.bin SOAK_BIG_FILE="$APP/themes/default/static/soak-big.bin" \
    "$DRIVER" 127.0.0.1:3000 8 50 "$SECONDS_TO_RUN" >"$OUT/driver.log" 2>&1 || driver_code=$?
echo "driver exited with $driver_code"
malloc_stats end
maps "$WASP_PID" "$OUT/maps-wasp-end.txt"
maps "$PID" "$OUT/maps-shim-end.txt"
# Then 30 s with no traffic: what wasp holds once the site has gone quiet.
quiet_line() { echo "$1 wasp_anon_kb=$(field "$WASP_PID" RssAnon) wasp_rss_kb=$(field "$WASP_PID" VmRSS)" | tee -a "$OUT/quiet.txt"; }
quiet_line "traffic stopped:"
sleep 30
quiet_line "after 30 s quiet:"
malloc_stats quiet
stop_code=0
stop || stop_code=$?
kill "$SAMPLER" 2>/dev/null || true
ls -la "$WORK/backups" >"$OUT/backups.txt" 2>&1 || true

python3 "$here/soak-check.py" "$OUT" "$driver_code" "$stop_code"
