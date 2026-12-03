#!/usr/bin/env bash
# A long soak of the static bundle with the first site's settings (nex-db
# accounts and content, the messenger on, backups every hour), run as on the
# host: the start shim on PORT, wasp behind it on its Unix socket. The soak
# driver sends guest traffic from many visitors and keeps members signed in
# and chatting. Every minute it records wasp's and the shim's memory, open
# files and threads; at the end soak-check.py fails the run on growth, an
# error line, or a request that went wrong.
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
sed -i "s|^hosts = .*|hosts = [\"$HOST\"]|; s|^admin = .*|admin = \"admin@$HOST\"|" wasp.conf
cat >>wasp.conf <<EOF

[chat]
enabled = true

[backup]
path = "$WORK/backups"
every = "1h"
EOF
chmod 600 wasp.conf
for i in 1 2 3 4; do echo "soak-$i@$HOST $(secret)"; done >members.txt

PID=
start() {
    (cd "$APP" && exec env PORT=3000 "$@" node app.js) </dev/null >>"$LOG" 2>&1 &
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

start
WASP_PID="$(pgrep -P "$PID" -x wasp)"
echo "shim $PID, wasp $WASP_PID"

sample() {
    local t0 now
    t0="$(date +%s)"
    echo "seconds,wasp_rss_kb,wasp_fds,wasp_threads,shim_rss_kb,shim_fds,data_kb" >"$OUT/samples.csv"
    while kill -0 "$WASP_PID" 2>/dev/null; do
        now="$(date +%s)"
        printf '%s,%s,%s,%s,%s,%s,%s\n' \
            "$((now - t0))" \
            "$(awk '/^VmRSS/ {print $2}' "/proc/$WASP_PID/status" 2>/dev/null || echo 0)" \
            "$(ls "/proc/$WASP_PID/fd" 2>/dev/null | wc -l)" \
            "$(awk '/^Threads/ {print $2}' "/proc/$WASP_PID/status" 2>/dev/null || echo 0)" \
            "$(awk '/^VmRSS/ {print $2}' "/proc/$PID/status" 2>/dev/null || echo 0)" \
            "$(ls "/proc/$PID/fd" 2>/dev/null | wc -l)" \
            "$(du -sk "$APP/data" 2>/dev/null | cut -f1)" >>"$OUT/samples.csv"
        sleep 60
    done
}
sample &
SAMPLER=$!

driver_code=0
SOAK_HOST="$HOST" SOAK_FORWARDED=1 SOAK_MEMBERS="$APP/members.txt" \
    "$DRIVER" 127.0.0.1:3000 8 50 "$SECONDS_TO_RUN" >"$OUT/driver.log" 2>&1 || driver_code=$?
echo "driver exited with $driver_code"
stop_code=0
stop || stop_code=$?
kill "$SAMPLER" 2>/dev/null || true
ls -la "$WORK/backups" >"$OUT/backups.txt" 2>&1 || true

python3 "$here/soak-check.py" "$OUT" "$driver_code" "$stop_code"
