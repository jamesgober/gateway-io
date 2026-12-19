#!/usr/bin/env bash
# One capacity run inside WSL (or any Linux): builds the capacity driver
# from the source tar, then runs dev/ci/capacity-linux.sh on a CI bundle
# with the site on CAP_SERVER_CPUS and the driver on CAP_DRIVER_CPUS
# (default 0-23 and 24-31). wasp runs on its socket without the start shim,
# so no Node is needed. The password probe runs at CAP_PROBE_PER_S (20 by
# default) and the save probe at CAP_SAVE_PROBE_PER_S (30 by default, the
# visitors' own save rate at 1000); 0 turns either off. The visitors' own
# saves are sent as guest reads instead (CAP_SKIP=write by default;
# CAP_SKIP=none keeps them), so the save probe carries the saves and the disk
# the same load. The results land in <results folder>.
#
# The run's work folder (wasp, its store, backups) is on tmpfs
# (/dev/shm/cap-run-tmp) unless CAP_TMPFS=0, so the disk's sync times stay
# out of the measurement; the sampler stops the run when /dev/shm passes 75%
# or available memory drops under 8 GB (guard.txt, exit code 3).
# CAP_SYNC_COUNT=1 makes it a counting half: wasp runs under strace, its
# sync calls and positioned writes summed by file (syncs.txt, the calls in
# syncs.txt.calls.gz); the tracing slows wasp, so its timings aren't used. Before the driver starts, after the build, seed and compaction, the
# disk gate waits up to CAP_IO_GATE seconds (900) for the disk to settle
# (iogate.txt; on a timeout exit code 3). CAP_CRASH_AFTER=<seconds> makes
# it the crash test (wasp killed that long into the step, started again,
# every acknowledged save looked for: durability.txt; exit code 4 when one
# is missing).
#
# Every wait has a cap and a log line: the build 60 minutes, the run its
# steps plus 20 minutes. Anything of the run still alive after it is killed.
#
# Usage: wsl-capacity.sh <bundle folder> <live|tuned> <steps> <step seconds> <mixed|reads> <cpu threads> <workers> <source tar> <results folder>
set -euo pipefail
BUNDLE="${1:?bundle folder}"
CONFIG="${2:?live or tuned}"
STEPS="${3:?steps}"
SECS="${4:?step seconds}"
MIX="${5:?mixed or reads}"
THREADS="${6:-}"
WORKERS="${7:-}"
SRC_TAR="${8:?source tar}"
RESULTS="${9:?results folder}"
BASE="$HOME/cap-run"
mkdir -p "$BASE"
SHM_TMP=/dev/shm/cap-run-tmp
rm -rf "${BASE:?}/src" "${BASE:?}/tmp" "${BASE:?}/out" "${SHM_TMP:?}"
mkdir -p "$BASE/src"
tar -xf "$SRC_TAR" -C "$BASE/src"
# A shared target folder can hold a newer build of the same files.
find "$BASE/src" -name '*.rs' -exec touch {} +
cd "$BASE/src"
if ! CARGO_TARGET_DIR="$BASE/target" timeout --kill-after=60 3600 \
    cargo build --release --locked -j 8 -p wasp --no-default-features --features store-nex --example capacity >"$BASE/build.log" 2>&1; then
    echo "STOP: the capacity driver did not build within 60 minutes (or failed):"
    tail -5 "$BASE/build.log"
    exit 1
fi
OUT="$BASE/out"
if [ "${CAP_TMPFS:-1}" = 0 ]; then
    export TMPDIR="$BASE/tmp"
else
    export TMPDIR="$SHM_TMP"
fi
mkdir -p "$TMPDIR" "$OUT"
SAVE_LOG=
if [ -n "${CAP_CRASH_AFTER:-}" ]; then
    SAVE_LOG="$OUT/acknowledged.txt"
    : >"$SAVE_LOG"
fi
SYNCS="$OUT/syncs.txt"
# WSLENV hands an unset Windows variable over as empty, so "unset" can't
# mean anything here: write is the default, none keeps the visitors' saves.
SKIP="${CAP_SKIP:-write}"
[ "$SKIP" = none ] && SKIP=
[ "${CAP_SYNC_COUNT:-0}" = 1 ] || SYNCS=
GUARD=
[ "${CAP_TMPFS:-1}" = 0 ] || GUARD="$OUT/guard.txt"
n_steps="$(echo "$STEPS" | tr ',' '\n' | grep -c .)"
budget=$((n_steps * (SECS + 120) + 1200 + ${CAP_IO_GATE:-900}))
code=0
CAP_SYNC_COUNT="$SYNCS" CAP_IO_GATE="${CAP_IO_GATE:-900}" CAP_GUARD="$GUARD" CAP_CRASH_AFTER="${CAP_CRASH_AFTER:-}" CAP_SAVE_LOG="$SAVE_LOG" \
CAP_PROBE_PER_S="${CAP_PROBE_PER_S:-20}" CAP_SAVE_PROBE_PER_S="${CAP_SAVE_PROBE_PER_S:-30}" CAP_SKIP="$SKIP" CAP_WORKERS="$WORKERS" CAP_CPU_THREADS="$THREADS" CAP_MIX="$MIX" CAP_NO_SHIM=1 CAP_CONFIG="$CONFIG" \
    CAP_SERVER_CPUS="${CAP_SERVER_CPUS:-0-23}" CAP_DRIVER_CPUS="${CAP_DRIVER_CPUS:-24-31}" \
    timeout --kill-after=60 "$budget" bash dev/ci/capacity-linux.sh "$BUNDLE" "$BASE/target/release/examples/capacity" "$STEPS" "$SECS" "$OUT" >"$BASE/run.log" 2>&1 || code=$?
if [ "$code" = 124 ] || [ "$code" = 137 ]; then
    echo "STOP: the capacity run passed its cap of $budget s and was stopped"
elif [ "$code" = 3 ]; then
    echo "INVALID: $(cat "$OUT/guard.txt" 2>/dev/null || grep -h timeout "$OUT/iogate.txt" 2>/dev/null || echo "the run stopped itself")"
elif [ "$code" = 4 ]; then
    echo "DURABILITY FAILED: $(head -1 "$OUT/durability.txt" 2>/dev/null)"
elif [ "$code" != 0 ]; then
    echo "the capacity run exited with $code"
fi
# Whatever the run left behind (wasp, the driver, the sampler).
pkill -KILL -f "$BASE/" 2>/dev/null || true
rm -rf "$RESULTS"
mkdir -p "$RESULTS"
cp "$OUT"/summary.md "$OUT"/setup.txt "$OUT"/driver.log "$OUT"/samples.csv "$OUT"/samples.csv.threads "$BASE/run.log" "$RESULTS/" 2>/dev/null || true
cp "$OUT"/syncs.txt "$OUT"/syncs.txt.calls.gz "$OUT"/iogate.txt "$OUT"/guard.txt "$OUT"/durability.txt "$OUT"/acknowledged.txt "$RESULTS/" 2>/dev/null || true
rm -rf "${BASE:?}/out" "${BASE:?}/tmp" "${SHM_TMP:?}"
tail -3 "$BASE/run.log"
echo "C: free $(df -h /mnt/c | tail -1 | awk '{print $4}'), /dev/shm free $(df -h /dev/shm | tail -1 | awk '{print $4}')"
case "$code" in 3 | 4) exit "$code" ;; esac
