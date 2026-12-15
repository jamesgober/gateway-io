#!/usr/bin/env bash
# The disk gate before each half of a paired run, inside WSL: a plain
# `sync`, then a reading every 5 s until the disk is settled, which is all
# three of: Writeback at most WRITEBACK_KB, Dirty at most DIRTY_KB
# (/proc/meminfo), and io pressure over the last minute (`some avg60` in
# /proc/pressure/io) under PSI_AVG60 %. A half started while the previous
# one's writes were still going to disk ran slower on everything.
#
# Prints one line, how long it waited and the reading it opened on, and
# exits 0; or, when the disk hasn't settled within <cap seconds>, prints
# "io gate timeout" with the last reading and exits 3. Nothing beyond
# `sync` is done to the machine.
#
# Usage: wsl-io-gate.sh <cap seconds>
set -u
CAP="${1:?cap in seconds}"
WRITEBACK_KB=1024
DIRTY_KB=32768
PSI_AVG60=1.00

reading() {
    local dirty writeback avg60
    dirty=$(awk '/^Dirty:/ {print $2}' /proc/meminfo)
    writeback=$(awk '/^Writeback:/ {print $2}' /proc/meminfo)
    avg60=$(awk '/^some / {for (i = 2; i <= NF; i++) if ($i ~ /^avg60=/) {sub("avg60=", "", $i); print $i}}' /proc/pressure/io 2>/dev/null)
    echo "${dirty:-?} ${writeback:-?} ${avg60:-?}"
}
settled() {
    awk -v d="$1" -v w="$2" -v p="$3" -v D="$DIRTY_KB" -v W="$WRITEBACK_KB" -v P="$PSI_AVG60" \
        'BEGIN { exit !(d != "?" && w != "?" && p != "?" && d + 0 <= D && w + 0 <= W && p + 0 < P) }'
}

start=$(date +%s)
sync
while :; do
    read -r dirty writeback avg60 <<<"$(reading)"
    waited=$(($(date +%s) - start))
    if settled "$dirty" "$writeback" "$avg60"; then
        echo "io gate open after $waited s: dirty $dirty kB, writeback $writeback kB, io avg60 $avg60%"
        exit 0
    fi
    if [ "$waited" -ge "$CAP" ]; then
        echo "io gate timeout after $waited s: dirty $dirty kB, writeback $writeback kB, io avg60 $avg60%"
        exit 3
    fi
    sleep 5
done
