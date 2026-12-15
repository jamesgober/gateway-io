#!/usr/bin/env bash
# A capacity run of the static bundle: how many visitors wasp answers
# before it slows down or fails. The site is set up as on the host (nex-db
# accounts and content, devices on, backups every 10 minutes, the start
# shim on PORT with wasp behind it on its Unix socket), seeded with
# CAP_ACCOUNTS accounts (10,000, each a member and an editor) and
# CAP_LISTINGS listings (50,000), then the capacity driver adds visitors in
# steps. capacity-sample.py records CPU, memory, threads and the database's
# commits every 5 s, and capacity-report.py writes summary.md.
#
# CAP_CONFIG: `live` keeps the host's gateway settings (2 workers, 64
# passports each, 2 threads for sign-ins), `tuned` gives wasp the
# machine's CPUs for workers and sign-ins; CAP_CPU_THREADS with `live`
# changes only the CPU pool's threads, and CAP_WORKERS with it the
# workers. CAP_FRONT: `shim` sends the
# visitors to the start shim as Passenger does, `direct` straight to
# wasp's socket, to tell the shim's limit from wasp's. CAP_SERVER_CPUS and
# CAP_PROBE_PER_S adds the driver's fixed-rate password probe (sign-ins
# per second on accounts no visitor uses; off by default), and
# CAP_SAVE_PROBE_PER_S its fixed-rate save probe (saves per second on
# listings and accounts no visitor uses; off by default). CAP_SERVER_CPUS and
# CAP_DRIVER_CPUS (taskset lists) keep the site and the driver on their
# own CPUs. CAP_NO_SHIM=1 starts wasp on its socket without the shim, as
# the shim would (for a machine without Node); visitors then go direct.
# Every wait has a cap and says so in the log when it runs out: the
# driver gets its steps and 10 minutes more, a stop or the sampler 60 s.
#
# Usage: dev/ci/capacity-linux.sh <bundle folder> <capacity driver> <steps> <step seconds> <output folder>
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
BUNDLE="$(cd "${1:?the bundle folder}" && pwd)"
DRIVER="$(realpath "${2:?the capacity driver}")"
STEPS="${3:?the visitors at each step, comma separated}"
STEP_SECONDS="${4:?how long each step runs}"
OUT="$(mkdir -p "${5:?an output folder}" && cd "$5" && pwd)"
WORK="$(mktemp -d)"
APP="$WORK/wasp"
LOG="$OUT/wasp.log"
HOST=cap.test
CONFIG="${CAP_CONFIG:-live}"
FRONT="${CAP_FRONT:-shim}"
ACCOUNTS="${CAP_ACCOUNTS:-10000}"
LISTINGS="${CAP_LISTINGS:-50000}"
SERVER_CPUS="${CAP_SERVER_CPUS:-}"
DRIVER_CPUS="${CAP_DRIVER_CPUS:-}"
on_cpus() {
    local cpus="$1"
    shift
    if [ -n "$cpus" ]; then taskset -c "$cpus" "$@"; else "$@"; fi
}
# The same, in place of the shell that runs it: a process started in the
# background with it has the command's own pid, so its CPU can be read.
exec_on_cpus() {
    local cpus="$1"
    shift
    if [ -n "$cpus" ]; then exec taskset -c "$cpus" "$@"; else exec "$@"; fi
}

secret() { head -c 18 /dev/urandom | base64 | tr -d '/+='; }

# Waits up to $2 seconds for process $1 ($3 names it in the log), then
# kills it and says so. Returns the process's exit code, or 124 when it
# was killed.
wait_capped() {
    local pid="$1" secs="$2" what="$3" i
    for ((i = 0; i < secs; i++)); do
        kill -0 "$pid" 2>/dev/null || break
        sleep 1
    done
    if kill -0 "$pid" 2>/dev/null; then
        echo "$what still running after $secs s: killed" >&2
        kill -KILL "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
        return 124
    fi
    local code=0
    wait "$pid" || code=$?
    return "$code"
}

ulimit -n 65536 || ulimit -n "$(ulimit -Hn)"
cd "$WORK"
tar -xzf "$BUNDLE"/*.tar.gz
mv wasp-*-x86_64-linux-* wasp
cd "$APP"
cp wasp.conf.example wasp.conf
sed -i "s|^hosts = .*|hosts = [\"$HOST\"]|; s|^admin = .*|admin = \"admin@$HOST\"|; s|^level = \"warn\"|level = \"info\"|" wasp.conf
grep -q '^level = "info"' wasp.conf || { echo "the example's log level line moved" >&2; exit 1; }
grep -q '^workers = 2$' wasp.conf || { echo "the example's gateway settings moved" >&2; exit 1; }
if [ "$CONFIG" = tuned ]; then
    n="$(on_cpus "$SERVER_CPUS" nproc)"
    sed -i "s|^workers = 2$|workers = $n\ncpu_threads = $n|; s|^passports = 64$|passports = 256|" wasp.conf
elif [ -n "${CAP_CPU_THREADS:-}" ]; then
    # The host's settings with only the CPU pool's threads (and, with
    # CAP_WORKERS, the workers) changed.
    sed -i "s|^workers = 2$|workers = ${CAP_WORKERS:-2}\ncpu_threads = $CAP_CPU_THREADS|" wasp.conf
fi
cat >>wasp.conf <<EOF

[account]
avatar = true

[backup]
path = "$WORK/backups"
every = "10m"
EOF
chmod 600 wasp.conf
echo "gateway settings:"
sed -n '/^\[gateway\]/,/^\[/p' wasp.conf | grep -v '^#' | grep -v '^$'

head -c 4300000 /dev/urandom >themes/default/static/cap-big.bin
head -c 250000 /dev/urandom >themes/default/static/cap-large.bin

PID=
NO_SHIM="${CAP_NO_SHIM:-}"
if [ -n "$NO_SHIM" ]; then
    FRONT=direct
    # wasp stops when its standard input closes, as when the shim exits:
    # a pipe held open here stands in for the shim's.
    mkfifo "$WORK/stdin"
    exec 9<>"$WORK/stdin"
fi
ready() {
    if [ -n "$NO_SHIM" ]; then
        curl -s -o /dev/null -w '%{http_code}' --unix-socket "$APP/run/wasp.sock" -H "Host: $HOST" -H "X-Forwarded-For: 192.0.2.1" -H "X-Forwarded-Proto: https" "http://$HOST$1" || true
    else
        curl -s -o /dev/null -w '%{http_code}' -H "Host: $HOST" -H "X-Forwarded-For: 192.0.2.1" -H "X-Forwarded-Proto: https" "http://127.0.0.1:3000$1" || true
    fi
}
start() {
    if [ -n "$NO_SHIM" ]; then
        mkdir -p "$APP/run"
        chmod 700 "$APP/run"
        (cd "$APP" && exec env WASP_SOCKET="$APP/run/wasp.sock" WASP_CONFIG="$APP/wasp.conf" MALLOC_ARENA_MAX=2 "$@"             taskset -c "${SERVER_CPUS:-0-$(($(nproc) - 1))}" ./wasp) <"$WORK/stdin" >>"$LOG" 2>&1 &
        PID=$!
        local i
        for i in $(seq 1 600); do
            [ "$(ready /ready)" = 200 ] && return 0
            sleep 0.5
        done
        echo "not ready" >&2
        tail -n 40 "$LOG" >&2
        exit 1
    fi
    # The shim's own heap every minute (shim-memory.csv), as in the soak.
    (cd "$APP" && exec env PORT=3000 NODE_OPTIONS="--max-old-space-size=64 --max-semi-space-size=8" SOAK_SHIM_MEMORY="$OUT/shim-memory.csv" "$@" \
        taskset -c "${SERVER_CPUS:-0-$(($(nproc) - 1))}" node -r "$here/shim-memory.js" app.js) </dev/null >>"$LOG" 2>&1 &
    PID=$!
    local i
    for i in $(seq 1 600); do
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
    wait_capped "$PID" 60 "wasp, after the stop signal," || code=$?
    echo "stopped with $code"
}

start WASP_ADMIN_PASSWORD="$(secret)"
stop
python3 -c '
import secrets, sys
n, host = int(sys.argv[1]), sys.argv[2]
for i in range(n):
    print(f"cap-{i}@{host} {secrets.token_urlsafe(18)}")
' "$ACCOUNTS" "$HOST" >accounts.txt
"$DRIVER" seed-accounts data/nex accounts.txt "$(nproc)"
"$DRIVER" seed-listings data/nex "$LISTINGS" "$(nproc)"
./wasp db devices </dev/null
du -sh data/nex

t=$(date +%s)
start
echo "ready with $LISTINGS listings in $(($(date +%s) - t)) s"
if [ -n "$NO_SHIM" ]; then
    WASP_PID="$PID"
    SHIM_PID=0
else
    WASP_PID="$(pgrep -P "$PID" -x wasp)"
    SHIM_PID="$PID"
fi
echo "shim $SHIM_PID, wasp $WASP_PID"
for p in /posts/listing-7 /page/42 "/search?q=mercury" /feed.xml /theme/cap-big.bin; do
    echo "$p: $(ready "$p")"
done

case "$FRONT" in
    direct) TARGET="unix:$APP/run/wasp.sock" ;;
    *) TARGET=127.0.0.1:3000 ;;
esac
cores="$(on_cpus "$SERVER_CPUS" nproc)"
echo "$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //'), $(nproc) CPUs: the site on ${SERVER_CPUS:-all} ($cores), the driver on ${DRIVER_CPUS:-all}. Gateway settings: $CONFIG ($(sed -n '/^\[gateway\]/,/^\[/p' wasp.conf | grep -E '^(workers|passports|cpu_threads) ' | tr '\n' ' ' | sed 's/ *$//')). Visitors go to the $([ "$FRONT" = direct ] && echo "wasp socket directly" || echo "start shim"). $ACCOUNTS accounts, $LISTINGS listings, devices on.$([ "${CAP_MIX:-}" = reads ] && echo " Guest reads only (reads only).")$([ -n "${CAP_PROBE_PER_S:-}" ] && echo " Password probe: ${CAP_PROBE_PER_S} sign-ins/s.")$([ -n "${CAP_SAVE_PROBE_PER_S:-}" ] && echo " Save probe: ${CAP_SAVE_PROBE_PER_S} saves/s.")" >"$OUT/setup.txt"
cat "$OUT/setup.txt"

STOP_FILE="$WORK/sampler-stop"
CAP_PROBE_PER_S="${CAP_PROBE_PER_S:-}" CAP_SAVE_PROBE_PER_S="${CAP_SAVE_PROBE_PER_S:-}" CAP_HOST="$HOST" CAP_LISTINGS="$LISTINGS" CAP_BIG_PATH=/theme/cap-big.bin CAP_LARGE_PATH=/theme/cap-large.bin \
    exec_on_cpus "$DRIVER_CPUS" "$DRIVER" "$TARGET" "$STEPS" "$STEP_SECONDS" accounts.txt >"$OUT/driver.log" 2>&1 &
DRIVER_PID=$!
python3 "$here/capacity-sample.py" "$APP/run/admin.sock" "$WASP_PID" "$SHIM_PID" "$DRIVER_PID" "$OUT/samples.csv" "$STOP_FILE" &
SAMPLER=$!
driver_code=0
n_steps="$(echo "$STEPS" | tr ',' '\n' | grep -c .)"
wait_capped "$DRIVER_PID" "$((n_steps * STEP_SECONDS + 600))" "the capacity driver" || driver_code=$?
echo "driver exited with $driver_code"
touch "$STOP_FILE"
wait_capped "$SAMPLER" 60 "the sampler" || true
echo "error lines: $(grep -a -c '"level":"error"' "$LOG" || true)"
grep -a '"level":"error"' "$LOG" | head -5 || true
stop || true
ls -la "$WORK/backups" >"$OUT/backups.txt" 2>&1 || true
python3 "$here/capacity-report.py" "$OUT"
