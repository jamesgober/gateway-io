#!/usr/bin/env bash
# One half of a paired capacity run, from Windows (Git Bash): waits for the
# commit's CI, downloads its musl bundle, lays this harness (the capacity
# example and dev/ci/capacity-*) over the commit's source, and runs it in
# WSL with dev/perf/wsl-capacity.sh. Results go to $PERF_DIR/wsl-cap-<tag>.
#
# Every wait has a cap and a log line: CI $PERF_CI_WAIT seconds (3 hours by
# default), the download 10 minutes, the WSL run its steps plus 55 minutes.
#
# Exit codes: 0 a whole half; 3 an invalid half (the disk gate timed out or
# the tmpfs guard stopped it; the reason is the last line); 4 the crash
# test found an acknowledged save missing; anything else a failure that
# stops the pairs. These settings reach WSL when set (WSLENV): CAP_TMPFS,
# CAP_SYNC_COUNT, CAP_IO_GATE, CAP_CRASH_AFTER, CAP_SKIP, CAP_PROBE_PER_S,
# CAP_SAVE_PROBE_PER_S (see wsl-capacity.sh).
#
# Environment: PERF_DIR (a Windows folder for bundles and results),
# CAP_STEPS (visitors per step, required: a half run by hand, a retry
# above all, must name its step, never fall back to the whole ladder),
# CAP_STEP_SECONDS (default 300), PERF_WSL_DISTRO (default: WSL's default
# distribution). Retry a failed pair by running pair-run.sh again: it
# exports CAP_STEPS and starts a whole new pair.
#
# Usage: dev/perf/run-half.sh <full commit sha> <worktree with that commit> <tag>
set -u
SHA="${1:?full commit sha}"
REPO="${2:?worktree with that commit}"
TAG="${3:?tag}"
D="${PERF_DIR:?PERF_DIR: a folder for bundles and results}"
STEPS="${CAP_STEPS:?CAP_STEPS: the visitors per step, e.g. 250 or 250,500,1000,2000}"
SECS="${CAP_STEP_SECONDS:-300}"
CI_WAIT="${PERF_CI_WAIT:-10800}"
HARNESS="$(cd "$(dirname "$0")/../.." && pwd)"
C="${SHA:0:7}"
log() { echo "$(date -u +%H:%M:%S) $TAG: $*"; }

end=$(($(date +%s) + CI_WAIT))
while :; do
    r=$(gh run list -R jamesgober/gateway-io --commit "$SHA" --json databaseId,status,conclusion,workflowName \
        --jq '.[]|select(.workflowName=="CI")|"\(.databaseId) \(.status) \(.conclusion)"' 2>/dev/null | head -1)
    [ -n "$r" ] && [ "$(echo "$r" | cut -d' ' -f2)" = completed ] && break
    if [ "$(date +%s)" -gt "$end" ]; then
        log "STOP: CI on $C not finished after $CI_WAIT s"
        exit 1
    fi
    sleep 120
done
log "CI: $r"
[ "$(echo "$r" | cut -d' ' -f3)" = success ] || { log "STOP: CI on $C not green"; exit 1; }
rm -rf "$D/bundle-$C" && mkdir -p "$D/bundle-$C"
timeout 600 gh run download "$(echo "$r" | cut -d' ' -f1)" -R jamesgober/gateway-io -n wasp-bundle-x86_64-linux-musl -D "$D/bundle-$C" ||
    { log "STOP: bundle download failed or took over 10 minutes"; exit 1; }
T="$D/cap-src-$TAG"
rm -rf "$T" && mkdir -p "$T"
git -C "$REPO" archive --format=tar "$SHA" | tar --force-local -xf - -C "$T"
cp "$HARNESS/crates/wasp/examples/capacity.rs" "$T/crates/wasp/examples/"
cp "$HARNESS"/dev/ci/capacity-linux.sh "$HARNESS"/dev/ci/capacity-report.py "$HARNESS"/dev/ci/capacity-sample.py \
    "$HARNESS"/dev/ci/capacity-durability.py "$HARNESS"/dev/ci/capacity-syncs.py "$T/dev/ci/"
tar --force-local -cf "$D/cap-src-$TAG.tar" -C "$T" . && rm -rf "$T"

# Windows paths as WSL sees them.
wsl_path() { cygpath -m "$1" | sed -E 's|^([A-Za-z]):|/mnt/\L\1|'; }
n_steps="$(echo "$STEPS" | tr ',' '\n' | grep -c .)"
budget=$((n_steps * (SECS + 120) + 1200 + 3600 + 2400 + 900))
export WSLENV="${WSLENV:+$WSLENV:}CAP_TMPFS:CAP_SYNC_COUNT:CAP_IO_GATE:CAP_CRASH_AFTER:CAP_SKIP:CAP_PROBE_PER_S:CAP_SAVE_PROBE_PER_S"
distro=()
[ -n "${PERF_WSL_DISTRO:-}" ] && distro=(-d "$PERF_WSL_DISTRO")
log "run starts (cap $budget s)"
# The login profile read by hand, then the script exec'd in its place: a
# login shell (bash -l) ends with the profile's logout step's status, not
# the script's, and the exit codes 3 and 4 have to come through.
MSYS_NO_PATHCONV=1 timeout --kill-after=60 "$budget" wsl "${distro[@]}" --exec bash -c '. ~/.profile >/dev/null 2>&1; exec bash "$@"' bash \
    "$(wsl_path "$HARNESS")/dev/perf/wsl-capacity.sh" \
    "$(wsl_path "$D")/bundle-$C" live "$STEPS" "$SECS" mixed 8 8 "$(wsl_path "$D")/cap-src-$TAG.tar" "$(wsl_path "$D")/wsl-cap-$TAG"
code=$?
if [ "$code" = 124 ] || [ "$code" = 137 ]; then
    log "STOP: the WSL run passed its cap of $budget s; stopping what is left of it"
    MSYS_NO_PATHCONV=1 timeout 120 wsl "${distro[@]}" --exec pkill -KILL -f /cap-run/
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
head -14 "$D/wsl-cap-$TAG/summary.md" 2>/dev/null || { log "no summary: the run failed"; exit 1; }
