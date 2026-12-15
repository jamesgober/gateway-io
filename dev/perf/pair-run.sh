#!/usr/bin/env bash
# Paired capacity runs of two commits at one step, from Windows (Git Bash):
# main and the arm back to back, alternating which goes first, until
# PERF_VALID pairs are valid (dev/perf/pair-judge.py) or PERF_PAIRS have run.
# Each pair starts only once host CPU outside WSL has averaged under
# PERF_QUIET % for 3 minutes, so other work on the machine doesn't skew a
# pair; the judge then checks each half on its own. Inside each half, after
# the build, the seed and its compaction, the disk gate waits for the disk
# to settle before the driver starts (dev/ci/capacity-linux.sh). A half that
# ends invalid (the disk gate timed out, or the tmpfs guard stopped it)
# leaves its pair as it is, marked <prefix>-<step>-<n>-invalid.log with the
# reason, never run anyway; the judge counts it invalid and the run goes on
# with the next pair.
#
# After the pairs, one counting half per side (<prefix>-<step>-sync-main
# and -sync-<arm>, PERF_SYNC_SECONDS long, 300 by default), kept out of the
# timings: wasp under strace (CAP_SYNC_COUNT=1), the save probe the only
# writer (the visitors' sign-ins, saves, uploads and downloads sent as
# reads, the password probe off, the save probe at 30/s on both sides), so
# each sync it counts belongs to a save.
# The judge gates syncs per save on these. Already on disk, it is kept.
#
# The host disk sampler (dev/perf/host-disk.ps1, C: every 5 s, reported
# only) is started if it isn't writing.
# The host sampler (dev/perf/host-cpu.ps1) is started if it isn't writing.
# With no fresh sample for 10 minutes it is restarted once; with still none
# 5 minutes later the run stops with "sampler dead". Every other wait has a
# cap too: CI, the quiet window (PERF_GATE_HOURS, 16 by default) and each
# half (dev/perf/run-half.sh). A half that fails stops the run, so one
# side never runs alone. Run it again to retry: pair numbers with results
# already on disk (whole or half) are skipped, never run over, so a new
# pair is always whole and the judge leaves a lone half out.
#
# Environment: PERF_DIR (required), PERF_CPU_CSV (default
# $PERF_DIR/host-cpu.csv), PERF_PAIRS (14), PERF_VALID (3), PERF_QUIET (18),
# PERF_GATE_HOURS (16), PERF_DISK_CSV ($PERF_DIR/host-disk.csv),
# PERF_SYNC_SECONDS (300),
# PERF_CI_WAIT (10800 s), and run-half.sh's own.
#
# Usage: dev/perf/pair-run.sh <step> <prefix> <arm> <main sha> <main worktree> <arm sha> <arm worktree>
set -u
STEP="${1:?visitors at the step}"
PREFIX="${2:?prefix for the result folders}"
ARM="${3:?name of the arm}"
M="${4:?full sha of main}"
MW="${5:?worktree of main}"
P="${6:?full sha of the arm}"
PW="${7:?worktree of the arm}"
D="${PERF_DIR:?PERF_DIR: a folder for bundles and results}"
CSV="${PERF_CPU_CSV:-$D/host-cpu.csv}"
STOP_FILE="${CSV%.csv}.stop"
PAIRS="${PERF_PAIRS:-14}"
VALID="${PERF_VALID:-3}"
QUIET="${PERF_QUIET:-18}"
GATE_HOURS="${PERF_GATE_HOURS:-16}"
CI_WAIT="${PERF_CI_WAIT:-10800}"
DISK_CSV="${PERF_DISK_CSV:-$D/host-disk.csv}"
HERE="$(cd "$(dirname "$0")" && pwd)"
export CAP_STEPS="$STEP"
log() { echo "$(date -u +%H:%M:%S) $*"; }
now() { date +%s; }

# Seconds since the sampler's last row (a large number with none).
sample_age() {
    python - "$CSV" <<'PY'
import sys, time
try:
    # A sampler killed mid-line (a crash, a restart) can leave NUL bytes.
    rows = [l for l in open(sys.argv[1]).read().replace("\0", "").splitlines()[1:] if l.count(",") == 2]
    print(int(time.time()) - int(rows[-1].split(",")[0]) if rows else 10**9)
except (OSError, ValueError):
    print(10**9)
PY
}
start_sampler() {
    rm -f "$STOP_FILE"
    powershell.exe -NoProfile -Command "Start-Process -WindowStyle Hidden powershell.exe -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','$(cygpath -w "$HERE/host-cpu.ps1")','-Out','$(cygpath -w "$CSV")','-Stop','$(cygpath -w "$STOP_FILE")','-Hours','24'"
}
RESTARTED_AT=0
# Restarts a sampler silent for 10 minutes, once; stops the run when the
# restart brought no sample within 5 minutes.
check_sampler() {
    local age
    age=$(sample_age)
    if [ "$RESTARTED_AT" = 0 ]; then
        if [ "$age" -gt 600 ]; then
            log "no CPU sample for $age s: restarting the sampler (once)"
            start_sampler
            RESTARTED_AT=$(now)
        fi
    elif [ "$age" -gt $(($(now) - RESTARTED_AT)) ] && [ $(($(now) - RESTARTED_AT)) -ge 300 ]; then
        log "STOP: sampler dead: no CPU sample in the 5 minutes since it was restarted ($CSV)"
        exit 2
    fi
}
# Outside load averaged under QUIET over the last 3 minutes.
quiet() {
    python - "$CSV" "$QUIET" <<'PY'
import sys, time
rows = [l.split(",") for l in open(sys.argv[1]).read().replace("\0", "").splitlines()[1:] if l.count(",") == 2]
now = time.time()
o = []
for s, t, v in rows:
    try:
        if now - int(s) <= 180:
            o.append(float(t) - float(v))
    except ValueError:
        pass
sys.exit(0 if len(o) >= 20 and sum(o) / len(o) < float(sys.argv[2]) else 1)
PY
}
valid() { python "$HERE/pair-judge.py" "$D" "$PREFIX" "$ARM" "$CSV" | grep -c "^pair $STEP-[0-9]*: valid"; }

log "pairs at $STEP: main ${M:0:7}, $ARM ${P:0:7}"
# The sampler: started here if it isn't writing, and given a minute.
if [ "$(sample_age)" -gt 60 ]; then
    log "the CPU sampler isn't writing: starting it"
    start_sampler
    for _ in $(seq 1 30); do
        [ "$(sample_age)" -le 60 ] && break
        sleep 10
    done
    [ "$(sample_age)" -le 60 ] || { log "STOP: sampler dead: no CPU sample 5 minutes after starting it ($CSV)"; exit 2; }
fi
# The host disk sampler: report only, started if it isn't writing.
disk_age() {
    python - "$DISK_CSV" <<'PY'
import sys, time
try:
    rows = [l for l in open(sys.argv[1]).read().replace("\0", "").splitlines()[1:] if l.count(",") == 3]
    print(int(time.time()) - int(rows[-1].split(",")[0]) if rows else 10**9)
except (OSError, ValueError):
    print(10**9)
PY
}
if [ "$(disk_age)" -gt 60 ]; then
    log "the host disk sampler isn't writing: starting it"
    powershell.exe -NoProfile -Command "Start-Process -WindowStyle Hidden powershell.exe -ArgumentList '-NoProfile','-ExecutionPolicy','Bypass','-File','$(cygpath -w "$HERE/host-disk.ps1")','-Out','$(cygpath -w "$DISK_CSV")','-Stop','$(cygpath -w "${DISK_CSV%.csv}.stop")','-Hours','24'"
fi
# Both commits need green CI, or every half of the red one would fail.
for H in "$M" "$P"; do
    end=$(($(now) + CI_WAIT))
    until r=$(gh run list -R jamesgober/gateway-io --commit "$H" --json status,conclusion,workflowName \
        --jq '.[]|select(.workflowName=="CI")|"\(.status) \(.conclusion)"' 2>/dev/null | head -1) && [ "${r%% *}" = completed ]; do
        [ "$(now)" -gt "$end" ] && { log "STOP: CI on ${H:0:7} not finished after $CI_WAIT s"; exit 1; }
        sleep 120
    done
    [ "$r" = "completed success" ] || { log "STOP: CI on ${H:0:7} is $r"; exit 1; }
done

gate_end=$(($(now) + GATE_HOURS * 3600))
for i in $(seq 1 "$PAIRS"); do
    # A number already used, by a whole pair or a failed half, is kept as is.
    if compgen -G "$D/wsl-cap-$PREFIX-$STEP-$i-*" >/dev/null || compgen -G "$D/$PREFIX-$STEP-$i-*.log" >/dev/null; then
        continue
    fi
    v=$(valid)
    log "valid pairs at $STEP: $v"
    [ "$v" -ge "$VALID" ] && break
    until quiet; do
        check_sampler
        if [ "$(now)" -gt "$gate_end" ]; then
            log "STOP: no quiet window (outside load under $QUIET% for 3 minutes) within $GATE_HOURS h"
            exit 1
        fi
        sleep 60
    done
    log "pair $i starts"
    if [ $((i % 2)) -eq 0 ]; then order=(main "$ARM"); else order=("$ARM" main); fi
    for side in "${order[@]}"; do
        if [ "$side" = main ]; then sha=$M; wt=$MW; else sha=$P; wt=$PW; fi
        rc=0
        bash "$HERE/run-half.sh" "$sha" "$wt" "$PREFIX-$STEP-$i-$side" >"$D/$PREFIX-$STEP-$i-$side.log" 2>&1 || rc=$?
        if [ "$rc" = 3 ]; then
            echo "the $side half: $(grep -a 'INVALID' "$D/$PREFIX-$STEP-$i-$side.log" | tail -1)" >"$D/$PREFIX-$STEP-$i-invalid.log"
            log "pair $i invalid: $(cat "$D/$PREFIX-$STEP-$i-invalid.log")"
            continue 2
        fi
        if [ "$rc" != 0 ]; then
            log "STOP: the $side half of pair $i failed: $(grep -a 'STOP\|no summary\|DURABILITY' "$D/$PREFIX-$STEP-$i-$side.log" | tail -1)"
            exit 1
        fi
        check_sampler
    done
done
for side in main "$ARM"; do
    tag="$PREFIX-$STEP-sync-$side"
    [ -s "$D/wsl-cap-$tag/syncs.txt" ] && continue
    if [ "$side" = main ]; then sha=$M; wt=$MW; else sha=$P; wt=$PW; fi
    log "counting half: $side"
    # Both sides at the same save rate and length, so group commit batches alike.
    if ! CAP_SYNC_COUNT=1 CAP_SKIP=write,account,upload,download CAP_PROBE_PER_S=0 CAP_SAVE_PROBE_PER_S=30 CAP_STEP_SECONDS="${PERF_SYNC_SECONDS:-300}" \
        bash "$HERE/run-half.sh" "$sha" "$wt" "$tag" >"$D/$tag.log" 2>&1; then
        log "STOP: the counting half of $side failed: $(grep -a 'STOP\|INVALID\|no result' "$D/$tag.log" | tail -1)"
        exit 1
    fi
done
python "$HERE/pair-judge.py" "$D" "$PREFIX" "$ARM" "$CSV" "$DISK_CSV"
