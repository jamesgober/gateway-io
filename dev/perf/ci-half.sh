#!/usr/bin/env bash
# One half of a paired capacity run on a GitHub Linux runner, the CI
# counterpart of run-half.sh: downloads the commit's musl bundle from its CI
# run, lays this harness (the capacity example and dev/ci/capacity-*) over
# the commit's source, and runs dev/perf/wsl-capacity.sh on it with the
# site on CPUs 0-1 and the driver on 2-3, as the Capacity workflow does.
#
# In place of the Windows host sampler, the VM's CPU steal (time the
# hypervisor gave to others while this VM wanted it, from /proc/stat) is
# sampled every 5 s into the half's own host-cpu.csv, in the host sampler's
# columns (total_pct = steal, vm_pct = 0), so pair-judge.py applies the same
# limits to it: at most 25% per half, halves within 5 points.
#
# Exit codes as run-half.sh: 0 a whole half; 3 an invalid half (disk gate
# or tmpfs guard; the reason is the last line); 4 the crash test found an
# acknowledged save missing; anything else a failure that stops the pair.
#
# Environment: GH_TOKEN (actions: read), CAP_STEPS (required), CAP_STEP_SECONDS
# (300), and the CAP_* settings wsl-capacity.sh reads.
#
# Usage: dev/perf/ci-half.sh <full commit sha> <tag> <results dir>
set -u
SHA="${1:?full commit sha}"
TAG="${2:?tag}"
D="${3:?results dir}"
# Absolute: wsl-capacity.sh runs from its own source folder.
mkdir -p "$D" && D="$(cd "$D" && pwd)"
STEPS="${CAP_STEPS:?CAP_STEPS: the visitors at the step}"
SECS="${CAP_STEP_SECONDS:-300}"
HARNESS="$(cd "$(dirname "$0")/../.." && pwd)"
C="${SHA:0:7}"
W="$HOME/ci-half"
log() { echo "$(date -u +%H:%M:%S) $TAG: $*"; }
mkdir -p "$D" "$W"

r=$(gh run list -R jamesgober/gateway-io --commit "$SHA" --workflow CI --json databaseId,status,conclusion \
    --jq '.[]|"\(.databaseId) \(.status) \(.conclusion)"' 2>/dev/null | head -1)
[ "$(echo "$r" | cut -d' ' -f2,3)" = "completed success" ] || { log "STOP: CI on $C is not green ($r)"; exit 1; }
if [ ! -s "$W/bundle-$C/wasp-$C-x86_64-linux-musl.tar.gz" ]; then
    rm -rf "$W/bundle-$C" && mkdir -p "$W/bundle-$C"
    timeout 600 gh run download "$(echo "$r" | cut -d' ' -f1)" -R jamesgober/gateway-io -n wasp-bundle-x86_64-linux-musl -D "$W/bundle-$C" ||
        { log "STOP: bundle download failed or took over 10 minutes"; exit 1; }
fi
(cd "$W/bundle-$C" && sha256sum -c --quiet ./*.sha256) || { log "STOP: bundle checksum"; exit 1; }

T="$W/src-$TAG"
rm -rf "$T" && mkdir -p "$T"
git -C "$HARNESS" archive --format=tar "$SHA" | tar -xf - -C "$T"
cp "$HARNESS/crates/wasp/examples/capacity.rs" "$T/crates/wasp/examples/"
cp "$HARNESS"/dev/ci/capacity-linux.sh "$HARNESS"/dev/ci/capacity-report.py "$HARNESS"/dev/ci/capacity-sample.py \
    "$HARNESS"/dev/ci/capacity-durability.py "$HARNESS"/dev/ci/capacity-syncs.py "$T/dev/ci/"
tar -cf "$W/src-$TAG.tar" -C "$T" . && rm -rf "$T"

# The steal sampler, stopped when the half ends.
CSV="$W/host-cpu-$TAG.csv"
echo "t,total_pct,vm_pct" >"$CSV"
(
    read -r _ a b c d e f g h _ </proc/stat
    prev_all=$((a + b + c + d + e + f + g + h)) prev_steal=$h
    while sleep 5; do
        read -r _ a b c d e f g h _ </proc/stat
        all=$((a + b + c + d + e + f + g + h))
        dt=$((all - prev_all))
        [ "$dt" -gt 0 ] && echo "$(date +%s),$(awk -v s=$((h - prev_steal)) -v t="$dt" 'BEGIN {printf "%.2f", 100 * s / t}'),0" >>"$CSV"
        prev_all=$all prev_steal=$h
    done
) &
SAMPLER=$!
trap 'kill "$SAMPLER" 2>/dev/null' EXIT

n_steps="$(echo "$STEPS" | tr ',' '\n' | grep -c .)"
budget=$((n_steps * (SECS + 120) + 1200 + 3600 + 2400 + 900))
log "run starts (cap $budget s)"
code=0
CAP_SERVER_CPUS=0-1 CAP_DRIVER_CPUS=2-3 timeout --kill-after=60 "$budget" \
    bash "$HARNESS/dev/perf/wsl-capacity.sh" "$W/bundle-$C" live "$STEPS" "$SECS" mixed 8 8 "$W/src-$TAG.tar" "$D/wsl-cap-$TAG" || code=$?
kill "$SAMPLER" 2>/dev/null
cp "$CSV" "$D/wsl-cap-$TAG/host-cpu.csv" 2>/dev/null
# The runner's CPU model: runners differ, and which one a half ran on matters.
grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //' >"$D/wsl-cap-$TAG/cpu.txt" 2>/dev/null
rm -f "$W/src-$TAG.tar"
if [ "$code" = 124 ] || [ "$code" = 137 ]; then
    log "STOP: the run passed its cap of $budget s"
    pkill -KILL -f /cap-run/ || true
    exit 1
fi
if [ "$code" = 3 ]; then
    log "INVALID: $(cat "$D/wsl-cap-$TAG/guard.txt" 2>/dev/null || grep -h timeout "$D/wsl-cap-$TAG/iogate.txt" 2>/dev/null || echo "the run stopped itself")"
    exit 3
fi
if [ "$code" = 4 ]; then
    cat "$D/wsl-cap-$TAG/durability.txt" 2>/dev/null
    log "DURABILITY FAILED: an acknowledged save is missing after the restart"
    exit 4
fi
if [ -s "$D/wsl-cap-$TAG/durability.txt" ]; then
    cat "$D/wsl-cap-$TAG/durability.txt"
    log "durability: every acknowledged save is there after the restart"
    exit 0
fi
grep -q '^| [0-9]' "$D/wsl-cap-$TAG/summary.md" 2>/dev/null || { log "no result row in the summary: the run failed ($(grep -a -m1 -i 'error' "$D/wsl-cap-$TAG/driver.log" 2>/dev/null))"; exit 1; }
head -14 "$D/wsl-cap-$TAG/summary.md"
