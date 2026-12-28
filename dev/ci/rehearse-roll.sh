#!/usr/bin/env bash
# Runs deploy/roll.sh, as root, on two made-up systemd servers under
# WASP_INSTALL_ROOT, each running the real wasp: `live`, and `alpha`,
# which takes only builds recorded clean on live. Every check that fails is
# counted, and the run fails if any did.
#
# Usage (root): dev/ci/rehearse-roll.sh <folder with the bundle and its .sha256>
set -u
here="$(cd "$(dirname "$0")" && pwd)"
ROLL="$here/../../deploy/roll.sh"
DIST="$(cd "${1:?the folder with the bundle}" && pwd)"
TARBALL="$(ls "$DIST"/*.tar.gz | head -1)"
T=/srv/wasp-roll-test
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
HAD_WASP=; id wasp > /dev/null 2>&1 && HAD_WASP=1
rm -rf "${T:?}"
mkdir -p "$T/bundle" "$T/roll/installs"
tar -xzf "$TARBALL" -C "$T/bundle" || exit 1
BUNDLE="$(dirname "$(ls "$T"/bundle/*/wasp | head -1)")"
C="$("$BUNDLE/wasp" --version | sed -n 's/^wasp [^ ]* (\([0-9a-f]*\))$/\1/p')"
echo "the bundle's commit: $C"
cp "$TARBALL" "$TARBALL.sha256" "$T/"
B="$T/$(basename "$TARBALL")"
export WASP_NEW_PASSWORD="$(head -c 18 /dev/urandom | base64 | tr -d '/+=')x1A"
export WASP_ROLL_DIR="$T/roll"

want() { echo "rc=$2"; [ "$2" = "$1" ] || { echo "FAIL  exit $2, wanted $1"; FAILS=$((FAILS+1)); }; }
check() { if eval "$2"; then echo "ok    $1"; else echo "FAIL  $1"; FAILS=$((FAILS+1)); fi; }
FAILS=0

# A made-up systemd server in $T/<name>, wasp on <port>. The stand-in
# systemctl runs the real wasp as the user wasp, and stops only the wasp
# running from this server's folder.
server() {
    local name="$1" port="$2" R="$T/$1" S="$T/stubs-$1"
    mkdir -p "$S" "$R/run/systemd/system" "$R/etc/systemd/system"
    cat > "$S/systemctl" << X
#!/bin/bash
S="$S"; R="$R"
X
    cat >> "$S/systemctl" << 'X'
echo "systemctl $*" >> "$S/calls.log"
mine() { for p in $(pgrep -u wasp -x wasp); do [ "$(readlink "/proc/$p/cwd")" = "$R/opt/wasp" ] && echo "$p"; done; }
start() {
  mkdir -p "$R/run/wasp"; chown wasp:wasp "$R/run/wasp"; chmod 700 "$R/run/wasp"
  ( cd "$R/opt/wasp" && setsid runuser -u wasp -- env WASP_CONFIG="$R/etc/wasp/wasp.conf" \
      WASP_DATA_DIR="$R/var/lib/wasp" WASP_STATE_DIR="$R/var/lib/wasp/state" WASP_LOGS_DIR="$R/var/log/wasp" \
      WASP_CACHE_DIR="$R/var/cache/wasp" WASP_TEMP_DIR="$R/var/cache/wasp/tmp" WASP_RUNTIME_DIR="$R/run/wasp" \
      WASP_CONFIG_DIR="$R/etc/wasp" "$R/opt/wasp/wasp" >> "$S/wasp.log" 2>&1 & ) < /dev/null > /dev/null 2>&1
}
stop() {
  local p; p="$(mine)"; [ -n "$p" ] || return 0
  kill -TERM $p
  for _ in $(seq 1 50); do [ -z "$(mine)" ] && return 0; sleep 0.2; done
  kill -KILL $(mine) 2> /dev/null; true
}
case "$1" in
  daemon-reload) ;;
  is-enabled) [ -f "$S/enabled" ];;
  is-active) [ -n "$(mine)" ];;
  enable) touch "$S/enabled"; [ "$2" = --now ] && start;;
  disable) rm -f "$S/enabled"; [ "$2" = --now ] && stop;;
  stop) stop;;
  restart) stop; start;;
  *) exit 1;;
esac
X
    chmod +x "$S/systemctl"
    echo "== $name: install"
    env WASP_INSTALL_ROOT="$R" PATH="$S:$PATH" "$BUNDLE/wasp" install --domain a.test --admin admin@a.test \
        --listen "127.0.0.1:$port" --yes > "$T/install-$name.log" 2>&1
    want 0 $?
    printf 'dir = %s\nservice = wasp\nconfig = %s\nroot = %s\npath = %s\n' \
        "$R/opt/wasp" "$R/etc/wasp/wasp.conf" "$R" "$S" > "$T/roll/installs/$name.conf"
}
serving() {
    [ "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: a.test' -H 'X-Forwarded-For: 192.0.2.1' \
        -H 'X-Forwarded-Proto: https' "http://127.0.0.1:$1/ready")" = 200 ]
}
roll() { bash "$ROLL" "$@" 2>&1; }

server live 18311
server alpha 18312
echo "after = live" >> "$T/roll/installs/alpha.conf"
echo "soak = 1440" >> "$T/roll/installs/alpha.conf"
check "both serve" 'serving 18311 && serving 18312'

echo "== list"
roll list; want 0 $?
check "list names both, on $C, locks free" '[ "$(roll list | grep -c "runs $C  lock free")" = 2 ]'

echo "== alpha first: refused, $C has not run clean on live"
OUT="$(roll up alpha "$B")"; rc=$?; echo "$OUT"; want 1 $rc
check "says why" 'echo "$OUT" | grep -q "has not run clean on live"'
check "alpha untouched" '[ ! -e "$T/alpha/opt/wasp/previous" ] && [ ! -e "$T/roll/records/alpha.log" ]'

echo "== a bundle that does not match its checksum"
mkdir -p "$T/bad" && cp "$B" "$T/bad/" && echo "0000000000000000000000000000000000000000000000000000000000000000  $(basename "$B")" > "$T/bad/$(basename "$B").sha256"
OUT="$(roll up live "$T/bad/$(basename "$B")")"; rc=$?; echo "$OUT"; want 1 $rc
check "refused before anything" '[ ! -e "$T/live/opt/wasp/previous" ]'

echo "== REAUTHENTICATE between two builds that already know it, or not 1"
OUT="$(REAUTHENTICATE=1 bash "$ROLL" up live "$B" 2>&1)"; rc=$?; echo "$OUT"; want 1 $rc
check "left on: refused" 'echo "$OUT" | grep -q "already runs nex-db 0.9.57"'
OUT="$(REAUTHENTICATE=0 bash "$ROLL" up live "$B" 2>&1)"; rc=$?; echo "$OUT"; want 1 $rc
check "0 is not off" 'echo "$OUT" | grep -q "only 1, or unset"'
check "refused before anything" '[ ! -e "$T/live/opt/wasp/previous" ]'

echo "== live"
roll up live "$B"; want 0 $?
check "rolled line" 'grep -q " rolled $C from $C$" "$T/roll/records/live.log"'
check "previous kept" '[ -x "$T/live/opt/wasp/previous/wasp" ]'
check "live serves" 'serving 18311'
check "the lock is let go while wasp runs" 'flock -n "$T/roll/locks/live.lock" true'

echo "== clean before its soak: refused"
OUT="$(roll clean live)"; rc=$?; echo "$OUT"; want 1 $rc
check "says how long it ran" 'echo "$OUT" | grep -q "has run 0 of its 120 minutes"'
# Three hours on: the rolled line moved back.
sed -i "s/^[^ ]* rolled /$(date -u -d '-3 hours' +%Y-%m-%dT%H:%M:%SZ) rolled /" "$T/roll/records/live.log"
roll clean live; want 0 $?
check "clean line" 'grep -q " clean $C$" "$T/roll/records/live.log"'

echo "== alpha, now that live ran it clean"
roll up alpha "$B"; want 0 $?
check "alpha rolled" 'grep -q " rolled $C from $C$" "$T/roll/records/alpha.log"'
check "alpha serves" 'serving 18312'

echo "== one install's lock holds only that install"
flock "$T/roll/locks/live.lock" sleep 30 &
HOLD=$!
sleep 1
OUT="$(roll up live "$B")"; rc=$?; echo "$OUT"; want 1 $rc
check "live refused: its lock is held" 'echo "$OUT" | grep -q "another roll holds its lock"'
check "status shows it held" 'roll status live | grep -q "lock held"'
roll up alpha "$B"; want 0 $?
kill "$HOLD" 2> /dev/null; wait "$HOLD" 2> /dev/null

echo "== quiet hours"
echo "quiet = $(date -u -d '-5 min' +%H:%M)-$(date -u -d '+5 min' +%H:%M)" >> "$T/roll/installs/alpha.conf"
OUT="$(roll up alpha "$B")"; rc=$?; echo "$OUT"; want 1 $rc
check "refused in the quiet hours" 'echo "$OUT" | grep -q "no rolls between"'
sed -i '/^quiet = /d' "$T/roll/installs/alpha.conf"

echo "== after a stop: no roll and no clean until accepted"
echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) stopped $C made up for the rehearsal" >> "$T/roll/records/alpha.log"
OUT="$(roll up alpha "$B")"; rc=$?; echo "$OUT"; want 1 $rc
check "up refused" 'echo "$OUT" | grep -q "its last roll stopped"'
OUT="$(roll clean alpha)"; rc=$?; echo "$OUT"; want 1 $rc
roll accept alpha; want 0 $?
check "accepted line" 'tail -1 "$T/roll/records/alpha.log" | grep -q " accepted $C$"'

echo "== the new build itself, with every new mail key set"
# The steps below stand an older build in for previous/; this one runs the
# real new build on the keys: its check, then a start that serves.
KCONF="$T/alpha/etc/wasp/wasp.conf"
cp -a "$KCONF" "$T/alpha-conf-plain"
printf '\n[mail]\nfrom = "Rehearsal <no-reply@a.test>"\nsendmail = "/bin/true"\nper_hour = 1000\nreset_per_hour = 60\nreset_most_per_hour = 240\nreset_known_per_hour = 20\n' >> "$KCONF"
OUT="$(cd "$T/alpha/opt/wasp" && env WASP_INSTALL_ROOT="$T/alpha" WASP_CONFIG="$KCONF" ./wasp check 2>&1)"; rc=$?
echo "$OUT" | tail -3; want 0 $rc
LOG0="$(wc -l < "$T/stubs-alpha/wasp.log")"
env PATH="$T/stubs-alpha:$PATH" systemctl restart wasp
for _ in $(seq 1 100); do serving 18312 && break; sleep 0.2; done
check "it starts and serves with them" 'serving 18312'
check "no unknown key in its log" '! tail -n +"$((LOG0 + 1))" "$T/stubs-alpha/wasp.log" | grep -q "unknown key"'
cat "$T/alpha-conf-plain" > "$KCONF"
env PATH="$T/stubs-alpha:$PATH" systemctl restart wasp
for _ in $(seq 1 100); do serving 18312 && break; sleep 0.2; done
check "and serves again without them" 'serving 18312'

echo "== back, with keys the build in previous/ doesn't know"
# previous/ is the same build here: a stand-in in front of it refuses the
# new mail keys, as an older build would.
mkdir -p "$T/real"
cp -a "$T/alpha/opt/wasp/previous/wasp" "$T/real/wasp"
cat > "$T/alpha/opt/wasp/previous/wasp" << 'X'
#!/bin/bash
if [ "${1:-}" = check ] && grep -q 'reset_\|rehearsal-refuse' "${WASP_CONFIG:-wasp.conf}"; then
  echo "unknown key mail.reset_per_hour" >&2; exit 1
fi
exec /srv/wasp-roll-test/real/wasp "$@"
X
chmod --reference="$T/real/wasp" "$T/alpha/opt/wasp/previous/wasp"
ACONF="$T/alpha/etc/wasp/wasp.conf"
cp -a "$ACONF" "$T/alpha-conf-before"
printf '\n[mail]\nreset_per_hour = 10\nreset_most_per_hour = 40\n' >> "$ACONF"
cp -a "$ACONF" "$T/alpha-conf-keys"
MODE="$(stat -c '%a %U %G' "$ACONF")"
# Something else previous/ refuses as well: the keys alone don't fix it.
echo "# rehearsal-refuse" >> "$ACONF"
SUM="$(sha256sum < "$ACONF")"
OUT="$(roll back alpha)"; rc=$?; echo "$OUT"; want 1 $rc
check "a refused rollback stops" 'echo "$OUT" | grep -q "STOP: the build in previous/ refuses"'
check "and leaves the configuration as it was" '[ "$(sha256sum < "$ACONF")" = "$SUM" ]'
check "with no copy made" '! ls "$ACONF".before-back-* > /dev/null 2>&1'
check "no back line" '! tail -1 "$T/roll/records/alpha.log" | grep -q " back to "'
cat "$T/alpha-conf-keys" > "$ACONF"
roll back alpha; want 0 $?
check "back line" 'tail -1 "$T/roll/records/alpha.log" | grep -q " back to $C from $C$"'
check "the new keys taken out" '! grep -q "reset_" "$ACONF"'
check "the rest kept" 'diff <(grep -v "^\[mail\]$" "$ACONF" | sed "/^$/d") <(sed "/^$/d" "$T/alpha-conf-before")'
check "owner and mode kept" '[ "$(stat -c "%a %U %G" "$ACONF")" = "$MODE" ]'
check "the old file kept beside it" 'grep -q "reset_most_per_hour = 40" "$ACONF".before-back-*'
OUT="$(roll back alpha)"; rc=$?; echo "$OUT"; want 0 $rc
check "a second back has nothing to take out" '! echo "$OUT" | grep -q "took out"'
check "alpha serves after it" 'serving 18312'
check "live untouched by alpha's rolls" '[ "$(grep -c " rolled " "$T/roll/records/live.log")" = 1 ]'

echo "== status"
roll status alpha; want 0 $?

echo "== clean up"
for n in live alpha; do PATH="$T/stubs-$n:$PATH" systemctl stop; done
[ -n "$HAD_WASP" ] || { userdel wasp 2> /dev/null; groupdel wasp 2> /dev/null; }
rm -rf "${T:?}"
echo "FAILS=$FAILS"
[ "$FAILS" = 0 ]
