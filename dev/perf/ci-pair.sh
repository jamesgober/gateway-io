#!/usr/bin/env bash
# One pair on one GitHub Linux runner (the Capacity pairs workflow): main and
# the arm back to back on the same VM, in pair-run.sh's order (an even pair
# runs main first, an odd one the arm first). Both halves of a pair always
# share a runner; pairs run side by side on runners of their own.
#
# A half that ends invalid (exit 3) leaves the pair as it is, marked
# <prefix>-<step>-<n>-invalid.log with the reason, and the job passes: the
# judge counts it invalid. A half that fails stops the pair and fails the
# job, so one side never stands alone.
#
# Usage: dev/perf/ci-pair.sh <n> <step> <prefix> <arm> <main sha> <arm sha> <results dir>
set -u
N="${1:?pair number}" STEP="${2:?step}" PREFIX="${3:?prefix}" ARM="${4:?arm}"
M="${5:?main sha}" P="${6:?arm sha}" D="${7:?results dir}"
HERE="$(cd "$(dirname "$0")" && pwd)"
export CAP_STEPS="$STEP"
mkdir -p "$D" && D="$(cd "$D" && pwd)"
if [ $((N % 2)) -eq 0 ]; then order=(main "$ARM"); else order=("$ARM" main); fi
for side in "${order[@]}"; do
    if [ "$side" = main ]; then sha=$M; else sha=$P; fi
    tag="$PREFIX-$STEP-$N-$side"
    bash "$HERE/ci-half.sh" "$sha" "$tag" "$D" 2>&1 | tee "$D/$tag.log"
    rc=${PIPESTATUS[0]}
    if [ "$rc" = 3 ]; then
        echo "the $side half: $(grep -a 'INVALID' "$D/$tag.log" | tail -1)" >"$D/$PREFIX-$STEP-$N-invalid.log"
        echo "pair $N invalid: $(cat "$D/$PREFIX-$STEP-$N-invalid.log")"
        exit 0
    fi
    [ "$rc" = 0 ] || { echo "STOP: the $side half of pair $N failed (exit $rc)"; exit 1; }
done
