#!/usr/bin/env bash
# Rolls a build to one wasp install at a time, on a server with several
# (a live site and the test sites before it). Run as root.
#
#   roll.sh list                      every install: the build it runs, its last record
#   roll.sh status <install>          one install, with its record
#   roll.sh up <install> <bundle>     upgrade it to the bundle (`wasp upgrade`)
#   roll.sh clean <install>           record that the build it runs ran clean
#   roll.sh accept <install>          go on after a stop, keeping the build
#   roll.sh back <install> [option]   `wasp rollback` (option: --restore-before-upgrade)
#
# Each install is a file installs/<name>.conf beside this script (or in
# WASP_ROLL_DIR), with `key = value` lines:
#
#   dir    = /home/site/wasp     the application folder (required)
#   after  = live                take only builds recorded clean on that install
#   soak   = 120                 minutes a build runs before `clean` is taken (default 120)
#   quiet  = 06:05-08:25         UTC hours with no `up` (a nightly web server restart, say)
#   service = wasp               the systemd unit, when systemd runs it
#   config = /etc/wasp/wasp.conf its configuration (default: wasp.conf in dir)
#
# `wasp upgrade` and `wasp rollback` wait for every site of the install to
# answer /ready; this script adds the checks around them.
#
# REAUTHENTICATE=1 in the environment of `up`: the roll onto the first build
# on nex-db 0.9.57 or later, and a roll forward again after going back to an
# earlier one, which run `wasp upgrade --reauthenticate`. Exactly 1 or
# unset. `up` refuses it when the installed build already runs nex-db 0.9.57
# or later, and refuses the first roll onto one without it.
#
# Every install has its own lock (locks/<name>.lock), so two rolls of one
# install never overlap, while rolls of different installs can. Each
# install has a record (records/<name>.log), a line per event:
#
#   <time> rolled <commit> from <commit>   upgraded
#   <time> failed <commit> rc=<n>          the upgrade stopped and put the old files back
#   <time> stopped <commit> <why>          a check after an upgrade failed, or a rollback stopped
#   <time> clean <commit>                  ran its soak time clean
#   <time> accepted <commit>               an operator went on after a stop
#   <time> back to <commit> from <commit>  rolled back
#
# `back` first asks the build in previous/ to read the configuration. If it
# refuses, and the configuration holds keys newer than that build (NEW_KEYS:
# keys whose absence means their default), it asks again of a copy without
# them, and only when that reads does it write the copy over the
# configuration, keeping the file as it was in <config>.before-back-<time>.
#
# `up` refuses a build that the `after` install has no `clean` line for,
# refuses in the quiet hours, and refuses after a stop until `back` or
# `accept`. `clean` is refused before the build has run `soak` minutes;
# what it means (readings, smoke tests) is the operator's to check first.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
STATE="${WASP_ROLL_DIR:-$HERE}"

say() { printf '%s\n' "$*"; }
die() { say "$*" >&2; exit "${2:-1}"; }
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }

usage() { sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; }

# A key from an install's file, or the default given.
key() {
    local v
    v="$(sed -n "s/^[[:space:]]*$2[[:space:]]*=[[:space:]]*//p" "$STATE/installs/$1.conf" | tail -1 | sed 's/[[:space:]]*$//')"
    printf '%s' "${v:-${3:-}}"
}

install_file() {
    case "$1" in
        '' | *[!a-zA-Z0-9_-]*) die "an install name is letters, digits, - and _ ($1)" 64 ;;
    esac
    [ -f "$STATE/installs/$1.conf" ] || die "no install $1 ($STATE/installs/$1.conf)"
    DIR="$(key "$1" dir)"
    [ -n "$DIR" ] || die "$1: no dir in its file"
    [ -x "$DIR/wasp" ] || die "$1: no wasp in $DIR"
    CONF="$(key "$1" config "$DIR/wasp.conf")"
    SERVICE="$(key "$1" service)"
    RECORD="$STATE/records/$1.log"
}

# The commit a wasp binary names (`wasp --version`), or nothing.
commit_of() { "$1" --version 2>/dev/null | sed -n 's/^wasp [^ ]* (\([0-9a-f]\{7,40\}\))$/\1/p'; }

# One names the other: the short and the long form of a commit.
same() { [ -n "$1" ] && [ -n "$2" ] && case "$1" in "$2"*) true ;; *) case "$2" in "$1"*) true ;; *) false ;; esac ;; esac; }

record() { mkdir -p "$STATE/records" && say "$(now) $*" >> "$RECORD"; }
last_event() { [ -f "$RECORD" ] && tail -1 "$RECORD" | cut -d' ' -f2; }

# Takes the install's lock for the rest of the run, or stops.
lock() {
    mkdir -p "$STATE/locks"
    exec 9> "$STATE/locks/$1.lock"
    flock -n 9 || die "$1: another roll holds its lock"
}

# Runs a wasp command as root, without the lock: a site it starts must
# not hold the lock after this script ends.
wasp_root() { env ${ROOT:+WASP_INSTALL_ROOT="$ROOT"} PATH="${XPATH:+$XPATH:}$PATH" "$@" 9>&-; }

# `wasp check` on the install's configuration, run as `wasp rollback` runs
# it: in the application folder, as root (check opens nothing). What it
# said goes in CHECKED.
check_with() {
    CHECKED="$(cd "$DIR" && env ${ROOT:+WASP_INSTALL_ROOT="$ROOT"} WASP_CONFIG="${2:-$CONF}" "$1" check 2>&1 9>&-)"
}

# Keys an older build may not know, each set only to change its default: a
# rollback may take them out. Added to as releases add keys.
NEW_KEYS="mail.per_hour mail.reset_per_hour mail.reset_most_per_hour mail.reset_known_per_hour"

# Writes $1 without the NEW_KEYS lines (as `[table]` then `key =`, or as
# `table.key =`) to standard output.
without_new_keys() {
    awk -v keys="$NEW_KEYS" '
        BEGIN { n = split(keys, k, " "); for (i = 1; i <= n; i++) drop[k[i]] = 1 }
        /^[[:space:]]*\[[^]]+\][[:space:]]*(#.*)?$/ {
            s = $0; sub(/^[[:space:]]*\[[[:space:]]*/, "", s); sub(/[[:space:]]*\].*$/, "", s); table = s
        }
        /^[[:space:]]*[A-Za-z0-9_.-]+[[:space:]]*=/ {
            key = $0; sub(/^[[:space:]]*/, "", key); sub(/[[:space:]]*=.*$/, "", key)
            if ((table != "" && ((table "." key) in drop)) || (table == "" && (key in drop))) next
        }
        { print }
    ' "$1"
}

# Takes the NEW_KEYS out of the install's configuration, when the build in
# previous/ reads it that way: the trimmed file is made beside it and
# checked first, and only then written over it (in place, so it keeps its
# owner, mode and ACL), with the file as it was kept beside it. A write
# that fails puts the kept copy back. Says what it did; false, with the
# configuration as it was, when there was nothing to take out, previous/
# still refuses, or the write failed (the reason in CHECKED).
drop_new_keys() {
    local tmp kept
    tmp="$(mktemp "$(dirname "$CONF")/.roll-back.XXXXXX")" || { CHECKED="no room for a trimmed copy beside $CONF"; return 1; }
    without_new_keys "$CONF" > "$tmp" || { rm -f "$tmp"; CHECKED="could not trim $CONF"; return 1; }
    if cmp -s "$tmp" "$CONF"; then rm -f "$tmp"; return 1; fi
    chmod --reference="$CONF" "$tmp" 2> /dev/null
    if ! check_with "$DIR/previous/wasp" "$tmp"; then
        rm -f "$tmp"
        return 1
    fi
    kept="$CONF.before-back-$(date -u +%Y%m%dT%H%M%SZ)"
    cp -a "$CONF" "$kept" || { rm -f "$tmp"; CHECKED="could not keep a copy of $CONF"; return 1; }
    if ! cat "$tmp" > "$CONF"; then
        rm -f "$tmp"
        cat "$kept" > "$CONF" && CHECKED="writing $CONF failed; it was put back from $kept" \
            || CHECKED="writing $CONF failed, and putting it back failed too: the file as it was is $kept"
        return 1
    fi
    rm -f "$tmp"
    say "took out  keys previous/ doesn't know from $CONF; it was kept as $kept"
}

# Whether the time is inside a UTC window HH:MM-HH:MM.
quiet_now() {
    local w="$1" from to t
    [ -n "$w" ] || return 1
    from="${w%-*}"; to="${w#*-}"
    t="$(date -u +%H%M)"; from="${from/:/}"; to="${to/:/}"
    if [ "$from" -le "$to" ]; then [ "$t" -ge "$from" ] && [ "$t" -lt "$to" ]
    else [ "$t" -ge "$from" ] || [ "$t" -lt "$to" ]; fi
}

show() {
    local name="$1" c locked
    install_file "$name"
    c="$(commit_of "$DIR/wasp")"
    locked=free
    (exec 8< "$STATE/locks/$name.lock" && flock -n 8) 2> /dev/null || { [ -f "$STATE/locks/$name.lock" ] && locked=held; }
    say "$name  runs ${c:-a build naming no commit}  lock $locked  dir $DIR"
    if [ -f "$RECORD" ]; then
        local last rc
        last="$(grep -E ' (rolled|back) ' "$RECORD" | tail -1)"
        rc="$(set -- $last x x x x; case "$2" in rolled) say "$3" ;; back) say "$4" ;; esac)"
        [ -z "$rc" ] || same "$rc" "$c" || say "  the record says $rc, but $DIR/wasp is ${c:-unnamed}: rolled outside this script"
    fi
}

cmd="${1:-}"; shift || true
case "$cmd" in
    -h | --help | '') usage; exit 0 ;;
    list)
        [ "$(id -u)" = 0 ] || die "run as root"
        for f in "$STATE"/installs/*.conf; do
            [ -f "$f" ] || { say "no installs in $STATE/installs"; exit 0; }
            n="$(basename "$f" .conf)"
            (show "$n"; [ -f "$STATE/records/$n.log" ] && tail -1 "$STATE/records/$n.log" | sed 's/^/  /')
        done
        exit 0
        ;;
    status)
        [ "$(id -u)" = 0 ] || die "run as root"
        show "${1:?status <install>}"
        [ -f "$RECORD" ] && tail -10 "$RECORD" | sed 's/^/  /'
        exit 0
        ;;
    up | clean | accept | back) ;;
    *) usage; exit 64 ;;
esac

[ "$(id -u)" = 0 ] || die "run as root"
NAME="${1:?$cmd <install>}"; shift
install_file "$NAME"
ROOT="$(key "$NAME" root)"       # a made-up server, for trying it out
XPATH="$(key "$NAME" path)"      # stand-ins first on PATH, for the same
lock "$NAME"
NOW_C="$(commit_of "$DIR/wasp")"

case "$cmd" in
up)
    BUNDLE="${1:?up <install> <bundle.tar.gz>}"
    [ -f "$BUNDLE" ] || die "no $BUNDLE"
    [ -f "$BUNDLE.sha256" ] || die "no $BUNDLE.sha256 beside it"
    (cd "$(dirname "$BUNDLE")" && sha256sum -c --quiet "$(basename "$BUNDLE").sha256") || die "$BUNDLE does not match its checksum"
    quiet_now "$(key "$NAME" quiet)" && die "$NAME: no rolls between $(key "$NAME" quiet) UTC"
    [ "$(last_event)" = stopped ] && die "$NAME: its last roll stopped ($(tail -1 "$RECORD")); roll back or accept it first"
    # Beside the script, not in /tmp: /tmp is often mounted noexec.
    U="$(mktemp -d "$STATE/unpack.XXXXXX")"; trap 'rm -rf "$U"' EXIT
    tar -xzf "$BUNDLE" -C "$U" || die "$BUNDLE does not unpack"
    NEW="$(ls "$U"/*/wasp 2> /dev/null | head -1)"
    [ -x "$NEW" ] || die "$BUNDLE holds no wasp"
    C="$(commit_of "$NEW")"
    [ -n "$C" ] || die "the wasp in $BUNDLE names no commit"
    AFTER="$(key "$NAME" after)"
    if [ -n "$AFTER" ]; then
        OK=
        if [ -f "$STATE/records/$AFTER.log" ]; then
            while read -r _ ev c _; do
                [ "$ev" = clean ] && same "$c" "$C" && OK=1
            done < "$STATE/records/$AFTER.log"
        fi
        [ -n "$OK" ] || die "$NAME: $C has not run clean on $AFTER (roll.sh clean $AFTER, after its readings)"
    fi
    # A build that knows --reauthenticate runs nex-db 0.9.57 or later.
    # --- reauth_rule begin ---
    reauth_rule() { # <new wasp> <installed wasp> <REAUTHENTICATE>: why not, or nothing
        local n='' o=''
        case "$3" in "" | 1) ;; *) echo "REAUTHENTICATE is '$3': only 1, or unset"; return 1 ;; esac
        grep -aq -- '--reauthenticate' "$1" && n=1
        grep -aq -- '--reauthenticate' "$2" && o=1
        if [ -n "$3" ]; then
            [ -n "$n" ] || { echo "REAUTHENTICATE=1, but the new build has no --reauthenticate"; return 1; }
            [ -z "$o" ] || { echo "REAUTHENTICATE=1, but the installed build already runs nex-db 0.9.57 or later"; return 1; }
        elif [ -n "$n" ] && [ -z "$o" ]; then
            echo "the new build is the first on nex-db 0.9.57 here: roll it with REAUTHENTICATE=1"; return 1
        fi
        return 0
    }
    # --- reauth_rule end ---
    why="$(reauth_rule "$NEW" "$DIR/wasp" "${REAUTHENTICATE-}")" || die "$NAME: $why"
    say "rolling   $NAME from ${NOW_C:-unnamed} to $C${REAUTHENTICATE:+ (reauthenticating the database)}"
    wasp_root "$NEW" upgrade "$BUNDLE" --dir "$DIR" --commit "$C" ${SERVICE:+--service "$SERVICE"} ${REAUTHENTICATE:+--reauthenticate}
    rc=$?
    if [ "$rc" != 0 ]; then
        record "failed $C rc=$rc"
        die "$NAME: wasp upgrade stopped (rc=$rc); it put the old files back"
    fi
    record "rolled $C from ${NOW_C:-unnamed}"
    same "$(commit_of "$DIR/wasp")" "$C" || { record "stopped $C the install runs another build"; die "STOP: $DIR/wasp is not $C"; }
    check_with "$DIR/wasp" || { record "stopped $C wasp check refuses the configuration"; die "STOP: wasp check refuses $CONF: $(printf '%s' "$CHECKED" | tail -2)"; }
    if [ -x "$DIR/previous/wasp" ]; then
        check_with "$DIR/previous/wasp" || { record "stopped $C previous/ refuses the configuration"; die "STOP: the build in previous/ refuses $CONF, so a rollback would not start: $(printf '%s' "$CHECKED" | tail -2)"; }
        say "checked   previous/ reads the configuration"
    fi
    say "rolled    $NAME to $C; clean from $(date -u -d "+$(key "$NAME" soak 120) minutes" +"%Y-%m-%d %H:%MZ") at the earliest"
    ;;
clean)
    [ -n "$NOW_C" ] || die "$NAME: its wasp names no commit"
    [ "$(last_event)" = stopped ] && die "$NAME: its last roll stopped; roll back or accept it first"
    SOAK="$(key "$NAME" soak 120)"
    SINCE="$(grep -E ' (rolled|back) ' "$RECORD" 2> /dev/null | tail -1 | cut -d' ' -f1)"
    if [ -n "$SINCE" ]; then SINCE="$(date -u -d "$SINCE" +%s)"; else SINCE="$(stat -c %Z "$DIR/wasp")"; fi  # ctime: tar keeps the build's mtime
    RAN=$((($(date -u +%s) - SINCE) / 60))
    [ "$RAN" -ge "$SOAK" ] || die "$NAME: $NOW_C has run $RAN of its $SOAK minutes"
    record "clean $NOW_C"
    say "clean     $NAME $NOW_C after $RAN minutes"
    ;;
accept)
    [ "$(last_event)" = stopped ] || die "$NAME: its last roll did not stop"
    record "accepted ${NOW_C:-unnamed}"
    say "accepted  $NAME ${NOW_C:-unnamed}"
    ;;
back)
    case "${1:-}" in '' | --restore-before-upgrade) ;; *) die "back takes --restore-before-upgrade or nothing" 64 ;; esac
    [ -x "$DIR/previous/wasp" ] || die "$NAME: nothing in previous/"
    if ! check_with "$DIR/previous/wasp"; then
        drop_new_keys || die "STOP: the build in previous/ refuses $CONF, and taking out the keys a rollback may take out doesn't change that; $CONF is as it was: $(printf '%s' "$CHECKED" | tail -2)"
        check_with "$DIR/previous/wasp" || die "STOP: the build in previous/ refuses $CONF after the keys were taken out (the file as it was is kept beside it): $(printf '%s' "$CHECKED" | tail -2)"
    fi
    wasp_root "$DIR/wasp" rollback --dir "$DIR" ${SERVICE:+--service "$SERVICE"} ${1:+"$1"}
    rc=$?
    if [ "$rc" != 0 ]; then
        # It may have moved files before it stopped: say what runs now, and
        # hold further rolls until someone looks.
        C="$(commit_of "$DIR/wasp")"
        record "stopped ${C:-unnamed} wasp rollback stopped rc=$rc"
        die "STOP: $NAME: wasp rollback stopped (rc=$rc); it runs ${C:-a build naming no commit} now"
    fi
    C="$(commit_of "$DIR/wasp")"
    record "back to ${C:-unnamed} from ${NOW_C:-unnamed}"
    say "back      $NAME on ${C:-unnamed}"
    ;;
esac
