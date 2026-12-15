#!/usr/bin/env bash
# One capacity run inside WSL (or any Linux): builds the capacity driver
# from the source tar, then runs dev/ci/capacity-linux.sh on a CI bundle
# with the site on CAP_SERVER_CPUS and the driver on CAP_DRIVER_CPUS
# (default 0-23 and 24-31). wasp runs on its socket without the start shim,
# so no Node is needed. The password probe runs at CAP_PROBE_PER_S (20 by
# default) and the save probe at CAP_SAVE_PROBE_PER_S (10 by default); 0
# turns either off. The results land in <results folder>.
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
rm -rf "${BASE:?}/src" "${BASE:?}/tmp" "${BASE:?}/out"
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
export TMPDIR="$BASE/tmp"
mkdir -p "$TMPDIR"
n_steps="$(echo "$STEPS" | tr ',' '\n' | grep -c .)"
budget=$((n_steps * (SECS + 120) + 1200))
code=0
CAP_PROBE_PER_S="${CAP_PROBE_PER_S:-20}" CAP_SAVE_PROBE_PER_S="${CAP_SAVE_PROBE_PER_S:-10}" CAP_WORKERS="$WORKERS" CAP_CPU_THREADS="$THREADS" CAP_MIX="$MIX" CAP_NO_SHIM=1 CAP_CONFIG="$CONFIG" \
    CAP_SERVER_CPUS="${CAP_SERVER_CPUS:-0-23}" CAP_DRIVER_CPUS="${CAP_DRIVER_CPUS:-24-31}" \
    timeout --kill-after=60 "$budget" bash dev/ci/capacity-linux.sh "$BUNDLE" "$BASE/target/release/examples/capacity" "$STEPS" "$SECS" "$OUT" >"$BASE/run.log" 2>&1 || code=$?
if [ "$code" = 124 ] || [ "$code" = 137 ]; then
    echo "STOP: the capacity run passed its cap of $budget s and was stopped"
elif [ "$code" != 0 ]; then
    echo "the capacity run exited with $code"
fi
# Whatever the run left behind (wasp, the driver, the sampler).
pkill -KILL -f "$BASE/" 2>/dev/null || true
rm -rf "$RESULTS"
mkdir -p "$RESULTS"
cp "$OUT"/summary.md "$OUT"/setup.txt "$OUT"/driver.log "$OUT"/samples.csv "$BASE/run.log" "$RESULTS/" 2>/dev/null || true
rm -rf "${BASE:?}/out" "${BASE:?}/tmp"
tail -3 "$BASE/run.log"
echo "C: free $(df -h /mnt/c | tail -1 | awk '{print $4}')"
