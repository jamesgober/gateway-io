#!/usr/bin/env bash
# Walks deploy/CPANEL.md step by step on a clean Linux machine, with nginx in
# front (https, and plain http sent to https, as the host's Force HTTPS
# Redirect does) and the start shim behind it on PORT. Then the shim again
# the way Passenger runs it (a Unix socket, the client in
# `!~Passenger-Client-Address`, a stop by the end of standard input), a
# restart, a lost password, a backup and a restore. Every step that fails
# stops the run with the reason and the end of the log.
#
# Usage: dev/ci/rehearse-cpanel.sh <folder with the bundle and its .sha256>
# Needs: node, python3, nginx, openssl, sudo for nginx.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
BUNDLE="$(cd "${1:?the folder with the bundle}" && pwd)"
ACCOUNT="$(mktemp -d)" # stands in for the account's home folder
APP="$ACCOUNT/wasp"
LOG="$ACCOUNT/app.log"
HOST=rehearsal.test
# Visitors connect from 127.0.0.3: 127.0.0.1 is the trusted front end, and a
# request whose only hops are trusted ones has no client and is refused.
export SITE_SOURCE=127.0.0.3
ADMIN=admin@rehearsal.test
SITE="https://$HOST"
PASSWORD="$(head -c 24 /dev/urandom | base64 | tr -d '/+=')"
MID_PASSWORD="$(head -c 24 /dev/urandom | base64 | tr -d '/+=')"
NEW_PASSWORD="$(head -c 24 /dev/urandom | base64 | tr -d '/+=')"
JAR="$ACCOUNT/jar.json"
PID=

step() { printf '\n== %s\n' "$*"; }
fail() {
    echo "REHEARSAL FAILED: $*" >&2
    [ -f "$LOG" ] && { echo "--- the end of the log:" >&2; tail -n 40 "$LOG" >&2; }
    exit 1
}
site() { python3 "$here/site.py" "$@"; }
mode() { stat -c %a "$1"; }
# expect <wanted output> <command...>
expect() {
    local want="$1" got
    shift
    got="$("$@" 2>&1)" || fail "$* failed: $got"
    [ "$got" = "$want" ] || fail "$*: wanted $want, got $got"
    echo "ok: $* -> $got"
}
signed_in() { SITE_PASSWORD="$1" site "$SITE" sign-in "$ADMIN" --jar "$2" >/dev/null; }

# start_app [VAR=value...]: the shim on PORT=3000, as Passenger's generic
# setup runs it, its output appended to the log.
start_app() {
    (cd "$APP" && exec env PORT=3000 "$@" node app.js) </dev/null >>"$LOG" 2>&1 &
    PID=$!
    wait_ready "$SITE"
}

wait_ready() {
    local i
    for i in $(seq 1 120); do
        [ "$(site "$1" get /ready "${@:2}" 2>/dev/null)" = 200 ] && return 0
        kill -0 "$PID" 2>/dev/null || fail "the application exited while starting"
        sleep 0.5
    done
    fail "not ready after 60 s"
}

# stop_app: SIGTERM to the shim, as Passenger's Stop or Restart does; it must
# exit 0 once wasp has stopped cleanly.
stop_app() {
    kill -TERM "$PID"
    local code=0
    wait "$PID" || code=$?
    [ "$code" = 0 ] || fail "the application exited with $code on a stop"
    echo "ok: stopped cleanly"
}

step "1. Get the bundle: the checksum"
(cd "$BUNDLE" && sha256sum -c ./*.sha256) || fail "the checksum does not match"

step "2. Make the application folder"
cd "$ACCOUNT"
tar -xzf "$BUNDLE"/*.tar.gz
mv wasp-*-x86_64-linux-musl wasp
[ "$(mode wasp/wasp)" = 755 ] || fail "wasp is $(mode wasp/wasp), not 755"
for f in wasp themes/default app.js wasp.conf.example DEPLOY.md CPANEL.md BACKUP.md service; do
    [ -e "wasp/$f" ] || fail "the bundle has no $f, and CPANEL.md lists it"
done
echo "ok: $(ls wasp | tr '\n' ' ')"

step "3. Write wasp.conf"
cd "$APP"
cp wasp.conf.example wasp.conf
[ "$(grep -c 'CHANGE' wasp.conf)" -ge 2 ] || fail "wasp.conf.example does not mark the two lines to change"
sed -i "s|^hosts = .*|hosts = [\"$HOST\"]|; s|^admin = .*|admin = \"$ADMIN\"|" wasp.conf
grep -q "^hosts = \[\"$HOST\"\]$" wasp.conf || fail "no hosts line to change"
grep -q "^admin = \"$ADMIN\"$" wasp.conf || fail "no admin line to change"
# The first site's settings: the messenger on, backups on (step 8), and one
# line a request for the client check (step 7).
cat >>wasp.conf <<EOF

[chat]
enabled = true

[backup]
path = "$ACCOUNT/wasp-backups"
EOF
sed -i 's|^access_log = false|access_log = true|; s|^level = "warn"|level = "info"|' wasp.conf
grep -q '^access_log = true' wasp.conf || fail "no access_log line under [gateway]"
chmod 600 wasp.conf

step "4. Force HTTPS (nginx stands in for Apache and Passenger)"
openssl req -x509 -newkey rsa:2048 -nodes -subj "/CN=$HOST" -days 2 \
    -keyout "$ACCOUNT/tls.key" -out "$ACCOUNT/tls.crt" 2>/dev/null
sudo rm -f /etc/nginx/sites-enabled/default
sudo tee /etc/nginx/conf.d/rehearsal.conf >/dev/null <<EOF
map \$http_upgrade \$connection_upgrade { default upgrade; '' close; }
server {
    listen 127.0.0.1:80 default_server;
    return 301 https://\$host\$request_uri;
}
server {
    listen 127.0.0.1:443 ssl default_server;
    ssl_certificate $ACCOUNT/tls.crt;
    ssl_certificate_key $ACCOUNT/tls.key;
    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection \$connection_upgrade;
        proxy_read_timeout 300s;
    }
}
EOF
sudo nginx -t
# nginx listens on 127.0.0.1 only, where every request here goes: a shared
# runner's own services on other addresses (an outbound proxy on
# 127.0.0.2:443) don't get in its way. One holding 127.0.0.1 or every address
# on the port would fail nginx's start in a way that looks like ours: say
# what holds it instead.
sudo systemctl stop nginx 2>/dev/null || true
for port in 80 443; do
    held="$(ss -ltnH "sport = :$port" || true)"
    [ -n "$held" ] && { echo "listening on port $port before nginx starts:"; sudo ss -ltnp "sport = :$port"; }
    if echo "$held" | awk '{print $4}' | grep -qE '^(127\.0\.0\.1|0\.0\.0\.0|\*|\[::\]|\[::ffff:127\.0\.0\.1\]):'"$port"'$'; then
        fail "127.0.0.1:$port is taken on this machine before nginx starts (see above): the runner isn't clean"
    fi
done
sudo systemctl restart nginx || sudo nginx

step "5. Set up the application: the first start, with WASP_ADMIN_PASSWORD"
start_app WASP_ADMIN_PASSWORD="$PASSWORD"
echo "ok: ready"

step "6. The first admin account"
signed_in "$PASSWORD" "$JAR" || fail "the admin cannot sign in"
expect 200 site "$SITE" get /account --jar "$JAR"
expect 200 site "$SITE" get /admin --jar "$JAR"
site "$SITE" ws /ws/chat --jar "$JAR" || fail "the chat socket does not open through the shim"

step "7. Check it"
expect 200 site "$SITE" get /ready
expect 200 site "$SITE" get /health
expect "301 https://$HOST/health" curl -s -o /dev/null -w '%{http_code} %{redirect_url}' -H "Host: $HOST" http://127.0.0.1/health
# A GET that carries a body, then a second GET on the same connection: both
# answered at once, and the body never taken for a request of its own.
python3 "$here/get-body.py" 127.0.0.1:3000 "$HOST" || fail "a GET with a body went wrong at the shim"
python3 "$here/get-body.py" 127.0.0.1:443 "$HOST" --tls || fail "a GET with a body went wrong through the front end"
if ss -ltnpH 2>/dev/null | grep -q '"wasp"'; then fail "wasp listens on a TCP port"; fi
echo "ok: wasp listens on no TCP port"
[ "$(mode data)" = 700 ] || fail "data is $(mode data), not 700"
[ "$(mode run)" = 700 ] || fail "run is $(mode run), not 700"
[ -S run/wasp.sock ] || fail "run/wasp.sock is not a socket"
[ "$(mode run/wasp.sock)" = 600 ] || fail "run/wasp.sock is $(mode run/wasp.sock), not 600"
[ "$(mode data/gate.key)" = 600 ] || fail "data/gate.key is $(mode data/gate.key), not 600"
echo "ok: data 700, run 700, run/wasp.sock 600, data/gate.key 600"
# The client wasp sees is the one nginx saw, never one a visitor names.
expect 200 site "$SITE" get /health?client --source 127.0.0.2 --header "X-Forwarded-For: 203.0.113.66"
sleep 1
grep -q '"path":"/health".*"client":"127.0.0.2"' "$LOG" || fail "the access line does not name the client 127.0.0.2"
if grep -q '203.0.113.66' "$LOG"; then fail "a visitor's own X-Forwarded-For was believed"; fi
echo "ok: the client is 127.0.0.2, and the visitor's own field is ignored"
[ -d "$ACCOUNT/wasp-backups/nex" ] || fail "no backup at start"
[ ! -e "$ACCOUNT/wasp-backups/gate.key" ] || fail "the backup holds the master secret"
[ ! -e "$ACCOUNT/wasp-backups/nex/auth/keys" ] || fail "the backup holds the database's key file"
[ ! -e data/nex/auth/keys ] || fail "the database still has its own key file"
echo "ok: the backup made at start, with no key in it"

step "8. Restarting: a clean stop, and a start without the variable"
stop_app
start_app
expect 200 site "$SITE" get /account --jar "$JAR"
echo "ok: the session from before the restart is still signed in"

step "6b. A lost password: set while the site runs, and while it is stopped"
# While it runs, through the admin socket: the site keeps serving, the
# account's sessions are signed out, and an audit line says who did it.
printf '%s\n' "$MID_PASSWORD" | (cd "$APP" && timeout 60 ./wasp password "$ADMIN") \
    || fail "wasp password failed while the site was running"
kill -0 "$PID" 2>/dev/null || fail "the site stopped when the password was set"
expect 200 site "$SITE" get /health
expect 303 site "$SITE" get /account --jar "$JAR"
echo "ok: set while running; the site still serves and the old session is signed out"
sleep 1
grep -q 'password_reset_by_operator' "$LOG" || fail "no audit line for the password set while running"
echo "ok: the audit line password_reset_by_operator"
if signed_in "$PASSWORD" "$ACCOUNT/old.json" 2>/dev/null; then fail "the old password still signs in"; fi
signed_in "$MID_PASSWORD" "$JAR" || fail "the password set while running does not sign in"
echo "ok: the old password is refused, the new one signs in"
# While it is stopped, straight on the database.
stop_app
printf '%s\n' "$NEW_PASSWORD" | (cd "$APP" && ./wasp password "$ADMIN") || fail "wasp password failed with the site stopped"
start_app
expect 303 site "$SITE" get /account --jar "$JAR"
echo "ok: the session is signed out"
if signed_in "$MID_PASSWORD" "$ACCOUNT/old.json" 2>/dev/null; then fail "the previous password still signs in"; fi
signed_in "$NEW_PASSWORD" "$JAR" || fail "the password set while stopped does not sign in"
echo "ok: set while stopped; the previous password is refused, the new one signs in"

step "5b. The shim as Passenger runs it: a Unix socket, the client in !~Passenger-Client-Address, a stop by standard input"
stop_app
STUB="$ACCOUNT/passenger.sock"
mkfifo "$ACCOUNT/stdin"
exec 7<>"$ACCOUNT/stdin"
(exec 7>&- && cd "$APP" && STUB_SOCKET="$STUB" exec node "$here/passenger-stub.js" "$APP/app.js") \
    <"$ACCOUNT/stdin" >>"$LOG" 2>&1 &
PID=$!
# Passenger names the client on every request it passes on, so every request
# here does too: one without it is refused, as it should be.
PCLIENT='!~Passenger-Client-Address: 198.51.100.9'
wait_ready "unix:$STUB@$HOST" --header "$PCLIENT"
grep -q 'passenger-stub configure {"autoInstall":false}' "$LOG" || fail "the shim did not turn off Passenger's auto-install"
echo "ok: the shim names its server for Passenger (autoInstall false)"
expect 200 site "unix:$STUB@$HOST" get /health?passenger \
    --header '!~Passenger-Client-Address: 198.51.100.7' --header 'X-Forwarded-For: 203.0.113.67, 198.51.100.7'
sleep 1
grep -q '"path":"/health".*"client":"198.51.100.7"' "$LOG" || fail "under Passenger the client is not 198.51.100.7"
if grep -q '203.0.113.67' "$LOG"; then fail "under Passenger a visitor's own X-Forwarded-For was believed"; fi
expect 200 site "unix:$STUB@$HOST" get /health?passenger --header '!~Passenger-Client-Address: 198.51.100.8'
sleep 1
grep -q '"path":"/health".*"client":"198.51.100.8"' "$LOG" || fail "under Passenger, with no X-Forwarded-For, the client is not 198.51.100.8"
echo "ok: the client is Passenger's"
SITE_SCHEME=https site "unix:$STUB@$HOST" ws /ws/chat --jar "$JAR" --header "$PCLIENT" || fail "the chat socket does not open under Passenger"
exec 7>&-
code=0
wait "$PID" || code=$?
[ "$code" = 0 ] || fail "the end of standard input stopped it with $code"
echo "ok: the end of standard input stopped it cleanly"

step "5c. Passenger's watchdog kills the shim's process group: wasp closes its database by itself"
# The shim leads its own group here, as Passenger's core does; the watchdog
# ends a shutdown by killing that whole group.
# No copies folder yet is none (find fails there, and pipefail would stop the script).
copies() { { find "$APP/data/nex.crash-copies" -mindepth 1 -maxdepth 1 2>/dev/null || true; } | wc -l; }
start_grouped() {
    # A killed shim leaves Passenger's socket file behind; Passenger makes a
    # new one for each start.
    rm -f "$STUB"
    mkfifo "$ACCOUNT/stdin-g"
    exec 8<>"$ACCOUNT/stdin-g"
    (exec 8>&- && cd "$APP" && STUB_SOCKET="$STUB" exec setsid node "$here/passenger-stub.js" "$APP/app.js") \
        <"$ACCOUNT/stdin-g" >>"$LOG" 2>&1 &
    PID=$!
    wait_ready "unix:$STUB@$HOST" --header "$PCLIENT"
    WASP_PID="$(pgrep -P "$PID" -x wasp)" || fail "no wasp under the shim"
}
end_grouped() { exec 8>&-; rm -f "$ACCOUNT/stdin-g"; }
gone_within() {
    local i
    for i in $(seq 1 "$((2 * $2))"); do
        kill -0 "$1" 2>/dev/null || return 0
        sleep 0.5
    done
    return 1
}
before="$(copies)"
start_grouped
[ "$(ps -o pgid= -p "$WASP_PID" | tr -d ' ')" != "$(ps -o pgid= -p "$PID" | tr -d ' ')" ] \
    || fail "wasp is in the shim's process group"
echo "ok: wasp has a process group of its own"
kill -KILL -- "-$PID"
end_grouped
gone_within "$WASP_PID" 20 || fail "wasp still runs 20 s after the shim's group was killed"
[ -f "$APP/data/nex/CLOSED" ] || fail "wasp did not close its database after the shim's group was killed"
echo "ok: the shim's group killed, wasp closed its database and ended"

step "5d. The shim alone dies: wasp ends, and the next start comes up"
start_grouped
[ "$(copies)" = "$before" ] || fail "the start after the group kill copied the database: its stop was not clean"
echo "ok: no copy after that stop"
kill -KILL "$PID"
end_grouped
gone_within "$WASP_PID" 20 || fail "wasp still runs 20 s after the shim died"
echo "ok: wasp ended after the shim died"
start_grouped
echo "ok: the next start comes up (nothing holds the socket or the database)"
end_grouped
gone_within "$WASP_PID" 20 || fail "wasp did not stop when the shim's standard input closed"
wait "$PID" 2>/dev/null || true
echo "ok: stopped by standard input"

step "8b. Restore from the backup"
if "$APP/wasp" restore "$ACCOUNT/wasp-backups" "$ACCOUNT/wasp-data-bare" 2>/dev/null; then fail "a restore without the master secret went through"; fi
[ ! -e "$ACCOUNT/wasp-data-bare/nex" ] || fail "a refused restore left a database behind"
"$APP/wasp" restore "$ACCOUNT/wasp-backups" "$ACCOUNT/wasp-data-restored" --secret "$APP/data/gate.key" || fail "wasp restore failed"
grep -q '"action":"password_reset_by_operator"' "$ACCOUNT/wasp-backups/audit/audit.log" || fail "the backup holds no audit file"
grep -q '"action":"password_reset_by_operator"' "$ACCOUNT/wasp-data-restored/audit.log" || fail "the restore did not bring the audit file back"
[ "$(stat -c %a "$ACCOUNT/wasp-data-restored/audit.log")" = 600 ] || fail "the restored audit file is not owner-only"
echo "ok: the backup holds the audit file, and the restore brings it back"
sed -i "s|^path = \"data/nex\"|path = \"$ACCOUNT/wasp-data-restored/nex\"|" "$APP/wasp.conf"
grep -q "wasp-data-restored/nex" "$APP/wasp.conf" || fail "no nex.path line to change"
start_app
signed_in "$NEW_PASSWORD" "$ACCOUNT/restored.json" || fail "the restored site does not sign the admin in"
expect 200 site "$SITE" get /account --jar "$JAR"
echo "ok: the restored site signs in, and a session from before the backup is still signed in"
stop_app

step "The log"
errors="$(grep -c '"level":"error"' "$LOG" || true)"
[ "$errors" = 0 ] || { grep '"level":"error"' "$LOG" >&2; fail "$errors error lines in the log"; }
if grep -q 'refused to load' "$LOG"; then fail "a start was refused"; fi
echo "ok: no error lines"
echo
echo "REHEARSAL PASSED"
