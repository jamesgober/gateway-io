#!/usr/bin/env bash
# Runs `wasp install`, `upgrade` and `uninstall`, as root, on two made-up
# servers under WASP_INSTALL_ROOT: a cPanel account (stand-ins for uapi,
# Apache, nginx, Passenger, curl and setfacl) and a systemd host (a
# stand-in systemctl that runs the real wasp as the user wasp). Every check
# that fails is counted, and the run fails if any did.
#
# Usage (root): dev/ci/rehearse-install.sh <folder with the bundle and its .sha256>
set -u
DIST="$(cd "${1:?the folder with the bundle}" && pwd)"
TARBALL="$(ls "$DIST"/*.tar.gz | head -1)"
T=/srv/wasp-inst-test
ACCT=wasptest
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
MADE_ACCT=
HAD_WASP=; id wasp >/dev/null 2>&1 && HAD_WASP=1
id "$ACCT" >/dev/null 2>&1 || { useradd -m -s /bin/bash "$ACCT" && MADE_ACCT=1; }
APPDIR="/home/$ACCT/wasp-inst-test"
rm -rf "${T:?}" "${APPDIR:?}"
mkdir -p "$T/bundle"
tar -xzf "$TARBALL" -C "$T/bundle" || exit 1
BUNDLE="$(dirname "$(ls "$T"/bundle/*/wasp | head -1)")"
PW="$(head -c 18 /dev/urandom | base64 | tr -d '/+=')x1A"
export WASP_NEW_PASSWORD="$PW"

want() { echo "rc=$2"; [ "$2" = "$1" ] || { echo "FAIL  exit $2, wanted $1"; FAILS=$((FAILS+1)); }; }
check() { if eval "$2"; then echo "ok    $1"; else echo "FAIL  $1"; FAILS=$((FAILS+1)); fi; }
FAILS=0

########## cPanel ##########
R="$T/cpanel"; S="$T/stubs-cpanel"
mkdir -p "$S" "$R/usr/local/cpanel/scripts" "$R/var/cpanel/userdata/$ACCT" \
  "$R/opt/cpanel/ea-nodejs22/bin" "$R/opt/cpanel/ea-nodejs10/bin" "$R/etc/apache2/conf.d/userdata" \
  "$R/etc/nginx/conf.d/users" "$R/opt/cpanel/ea-passenger/run/passenger-instreg" "$R/docroot"
echo "11.138.0.30" > "$R/usr/local/cpanel/version"
for d in a.test b.a.test; do
  printf -- "---\ndocumentroot: %s\nip: 127.0.0.1\nssl_redirect: 0\n" "$R/docroot" > "$R/var/cpanel/userdata/$ACCT/$d"
done
for f in "$R/opt/cpanel/ea-nodejs22/bin/node" "$R/opt/cpanel/ea-nodejs10/bin/node"; do printf '#!/bin/sh\necho v\n' > "$f"; chmod +x "$f"; done
for f in ea-nginx rebuildhttpdconf restartsrv_httpd; do
  printf '#!/bin/sh\necho "%s $*" >> %s/calls.log\n' "$f" "$S" > "$R/usr/local/cpanel/scripts/$f"; chmod +x "$R/usr/local/cpanel/scripts/$f"
done
for f in apachectl nginx passenger-config; do
  printf '#!/bin/sh\necho "%s $*" >> %s/calls.log\n' "$f" "$S" > "$S/$f"; chmod +x "$S/$f"
done
# curl: a status code when asked for one, else the challenge token it fetched.
cat > "$S/curl" <<'X'
#!/bin/bash
echo "curl $*" >> "$(dirname "$0")/calls.log"
last="${!#}"
case " $* " in *"%{http_code}"*) echo 200;; *) basename "$last";; esac
X
# setfacl/getfacl on a state file.
cat > "$S/setfacl" <<'X'
#!/bin/bash
st="$(dirname "$0")/acl.txt"; touch "$st"
echo "setfacl $*" >> "$(dirname "$0")/calls.log"
case "$1" in
  -m) echo "$3 ${2}" >> "$st";;
  -x) grep -v "^$3 " "$st" > "$st.n"; mv "$st.n" "$st";;
  -d) ;;
esac
X
cat > "$S/getfacl" <<'X'
#!/bin/bash
st="$(dirname "$0")/acl.txt"; touch "$st"
p="${!#}"
grep "^$p u:" "$st" | sed 's/^.* u:\([^:]*\):\(.*\)$/user:\1:--\2/'
X
# uapi: Passenger apps in apps.txt (name|path|domain); Force HTTPS in the userdata.
cat > "$S/uapi" <<X
#!/bin/bash
S="$S"; R="$R"
X
cat >> "$S/uapi" <<'X'
echo "uapi $*" >> "$S/calls.log"
touch "$S/apps.txt"
user="${1#--user=}"; mod="$2"; fn="$3"; shift 3
declare -A a; for kv in "$@"; do case "$kv" in *=*) a["${kv%%=*}"]="${kv#*=}";; esac; done
ok() { echo "{\"result\":{\"status\":1,\"errors\":null,\"data\":$1}}"; }
case "$mod $fn" in
  "PassengerApps list_applications")
    out="{"; sep=""
    while IFS='|' read -r n p d; do [ -n "$n" ] && { out="$out$sep\"$n\":{\"path\":\"$p\",\"domain\":\"$d\"}"; sep=","; }; done < "$S/apps.txt"
    ok "$out}";;
  "PassengerApps register_application")
    echo "${a[name]}|${a[path]}|${a[domain]}" >> "$S/apps.txt"; ok "{}";;
  "PassengerApps unregister_application")
    grep -v "^${a[name]}|" "$S/apps.txt" > "$S/apps.n"; mv "$S/apps.n" "$S/apps.txt"; ok "{}";;
  "SSL toggle_ssl_redirect_for_domains")
    IFS=, read -ra ds <<< "${a[domains]}"
    for d in "${ds[@]}"; do sed -i "s/^ssl_redirect: .*/ssl_redirect: ${a[state]}/" "$R/var/cpanel/userdata/$user/$d"; done
    ok "{}";;
  *) echo "{\"result\":{\"status\":0,\"errors\":[\"stub: $mod $fn\"]}}";;
esac
X
chmod +x "$S"/*

# A hand-written nginx include for the second domain, to be put back.
mkdir -p "$R/etc/nginx/conf.d/users/$ACCT/b.a.test"
printf '# by hand\nlocation /old/ { return 404; }\n' > "$R/etc/nginx/conf.d/users/$ACCT/b.a.test/wasp-ws.conf"
ORIG="$(cat "$R/etc/nginx/conf.d/users/$ACCT/b.a.test/wasp-ws.conf")"

cp=(env WASP_INSTALL_ROOT="$R" PATH="$S:$PATH" "$BUNDLE/wasp")
echo "== cPanel: dry run"
"${cp[@]}" install --account $ACCT --domain a.test --domain b.a.test --admin admin@a.test --dir wasp-inst-test --dry-run; want 0 $?
check "dry run changed nothing" '[ ! -e "$APPDIR" ] && [ ! -e "$R/root" ] && [ ! -s "$S/apps.txt" ]'
echo "== cPanel: install"
"${cp[@]}" install --account $ACCT --domain a.test --domain b.a.test --admin admin@a.test --dir wasp-inst-test --yes; want 0 $?
M="$(ls -d "$R"/root/wasp-install-backups/*/ | head -1)"
echo "-- manifest"; cat "$M/manifest.txt"
check "two apps registered" '[ "$(wc -l < "$S/apps.txt")" = 2 ]'
check "node 22 picked" 'grep -q "nodejs=$R/opt/cpanel/ea-nodejs22/bin/node" "$S/calls.log"'
check "the shim's heap capped" '[ "$(grep "register_application" "$S/calls.log" | grep -c "envvar_name=NODE_OPTIONS envvar_value=--max-old-space-size=64 --max-semi-space-size=8")" = 2 ]'
check "Force HTTPS on" 'grep -q "ssl_redirect: 1" "$R/var/cpanel/userdata/$ACCT/a.test"'
check "passenger includes" '[ -f "$R/etc/apache2/conf.d/userdata/ssl/2_4/$ACCT/a.test/wasp-passenger.conf" ] && [ -f "$R/etc/apache2/conf.d/userdata/std/2_4/$ACCT/b.a.test/zz-wasp-shared.conf" ]'
check "nginx include replaced" 'grep -q "run-ws/ws.sock" "$R/etc/nginx/conf.d/users/$ACCT/b.a.test/wasp-ws.conf"'
check "hand-written one kept" '[ -f "$M/${R#/}/etc/nginx/conf.d/users/$ACCT/b.a.test/wasp-ws.conf" ]'
check "acl on the app folder" 'grep -q "^$APPDIR u:nobody:x" "$S/acl.txt"'
check "app folder private" '[ "$(stat -c %a "$APPDIR")" = 700 ] && [ "$(stat -c %U "$APPDIR")" = $ACCT ]'
check "wasp.conf 600 $ACCT" '[ "$(stat -c "%a %U" "$APPDIR/wasp.conf")" = "600 $ACCT" ]'
check "admin account made" '[ -d "$APPDIR/data/nex" ] && [ "$(stat -c %U "$APPDIR/data/nex")" = $ACCT ]'
check "wasp.conf has the hosts" 'grep -q "^hosts = \[\"a.test\", \"b.a.test\"\]" "$APPDIR/wasp.conf"'
check "audit: installed, the account's, 600" 'grep -q "\"action\":\"wasp_installed\"" "$APPDIR/data/audit.log" && [ "$(stat -c "%U %a" "$APPDIR/data/audit.log")" = "$ACCT 600" ]'
check "challenge file removed" '[ -z "$(ls "$R/docroot/.well-known/acme-challenge")" ]'
echo "== cPanel: again"
"${cp[@]}" install --account $ACCT --domain a.test --domain b.a.test --admin admin@a.test --dir wasp-inst-test --yes | grep -v "^already"; want 0 "${PIPESTATUS[0]}"
check "no second app" '[ "$(wc -l < "$S/apps.txt")" = 2 ]'
echo "== cPanel: uninstall dry run"
"${cp[@]}" uninstall --dry-run; want 0 $?
echo "== cPanel: uninstall"
"${cp[@]}" uninstall --yes; want 0 $?
check "apps gone" '[ ! -s "$S/apps.txt" ]'
check "Force HTTPS off" 'grep -q "ssl_redirect: 0" "$R/var/cpanel/userdata/$ACCT/a.test" && grep -q "ssl_redirect: 0" "$R/var/cpanel/userdata/$ACCT/b.a.test"'
check "passenger includes gone" '[ -z "$(find "$R/etc/apache2" -type f)" ]'
check "nginx include a.test gone" '[ ! -e "$R/etc/nginx/conf.d/users/$ACCT/a.test/wasp-ws.conf" ]'
check "hand-written include back" '[ "$(cat "$R/etc/nginx/conf.d/users/$ACCT/b.a.test/wasp-ws.conf")" = "$ORIG" ]'
check "acl gone" '! grep -q "^$APPDIR " "$S/acl.txt"'
check "data kept" '[ -d "$APPDIR/data/nex" ]'
check "audit: uninstalled" 'grep -q "\"action\":\"wasp_uninstalled\"" "$APPDIR/data/audit.log"'
check "marked undone" '[ -f "$M/uninstalled.txt" ]'
check "apache rebuilt, nginx reloaded" '[ "$(grep -c "^restartsrv_httpd" "$S/calls.log")" -ge 2 ] && [ "$(grep -c "^ea-nginx reload" "$S/calls.log")" -ge 2 ]'
echo "== cPanel: uninstall again"
"${cp[@]}" uninstall --yes; want 0 $?

########## systemd ##########
R="$T/systemd"; S="$T/stubs-systemd"; PORT=18299
mkdir -p "$S" "$R/run/systemd/system" "$R/etc/systemd/system"
cat > "$S/systemctl" <<X
#!/bin/bash
S="$S"; R="$R"
X
cat >> "$S/systemctl" <<'X'
echo "systemctl $*" >> "$S/calls.log"
pidf="$S/wasp.pid"
start() {
  mkdir -p "$R/run/wasp"; chown wasp:wasp "$R/run/wasp"; chmod 700 "$R/run/wasp"
  ( cd "$R/opt/wasp" && setsid runuser -u wasp -- env WASP_CONFIG="$R/etc/wasp/wasp.conf" \
      WASP_DATA_DIR="$R/var/lib/wasp" WASP_STATE_DIR="$R/var/lib/wasp/state" WASP_LOGS_DIR="$R/var/log/wasp" \
      WASP_CACHE_DIR="$R/var/cache/wasp" WASP_TEMP_DIR="$R/var/cache/wasp/tmp" WASP_RUNTIME_DIR="$R/run/wasp" \
      WASP_CONFIG_DIR="$R/etc/wasp" "$R/opt/wasp/wasp" >> "$S/wasp.log" 2>&1 & echo $! > "$pidf" ) </dev/null >/dev/null 2>&1
}
stop() { [ -f "$pidf" ] && { pkill -TERM -u wasp -x wasp; sleep 2; rm -f "$pidf"; }; true; }
case "$1" in
  daemon-reload) ;;
  is-enabled) [ -f "$S/enabled" ];;
  is-active) pgrep -u wasp -x wasp >/dev/null;;
  enable) touch "$S/enabled"; [ "$2" = --now ] && start;;
  disable) rm -f "$S/enabled"; [ "$2" = --now ] && stop;;
  stop) stop;;
  restart) stop; start;;
  *) exit 1;;
esac
X
chmod +x "$S/systemctl"
sd=(env WASP_INSTALL_ROOT="$R" PATH="$S:$PATH" "$BUNDLE/wasp")
echo "== systemd: refuses cPanel-only options"
"${sd[@]}" install --systemd --account x --domain a.test --admin admin@a.test --dry-run; want 78 $?
echo "== systemd: dry run"
"${sd[@]}" install --domain a.test --admin admin@a.test --listen 127.0.0.1:$PORT --dry-run; want 0 $?
echo "== systemd: install"
"${sd[@]}" install --domain a.test --admin admin@a.test --listen 127.0.0.1:$PORT --yes; want 0 $?
M="$(ls -d "$R"/root/wasp-install-backups/*/ | head -1)"
echo "-- manifest"; cat "$M/manifest.txt"
echo "-- wasp.conf (paths)"; grep -E "^(theme|path|listen|file|hosts|admin|socket|ingress|trusted_proxies) =" "$R/etc/wasp/wasp.conf"
check "user wasp" 'id wasp >/dev/null 2>&1'
check "files root's" '[ "$(stat -c "%U %a" "$R/opt/wasp/wasp")" = "root 755" ] && [ "$(stat -c "%U %a" "$R/opt/wasp")" = "root 755" ]'
check "config root:wasp 640" '[ "$(stat -c "%U %G %a" "$R/etc/wasp/wasp.conf")" = "root wasp 640" ]'
check "data wasp 700" '[ "$(stat -c "%U %a" "$R/var/lib/wasp")" = "wasp 700" ] && [ -d "$R/var/lib/wasp/nex" ]'
check "unit written" 'grep -q "^ExecStart=/opt/wasp/wasp" "$R/etc/systemd/system/wasp.service"'
check "serving" '[ "$(curl -s -o /dev/null -w "%{http_code}" -H "Host: a.test" -H "X-Forwarded-For: 192.0.2.1" -H "X-Forwarded-Proto: https" http://127.0.0.1:$PORT/ready)" = 200 ]'
check "admin socket open" '[ -S "$R/run/wasp/admin.sock" ]'
check "password while running" 'echo "$PW-2nd" | runuser -u wasp -- env WASP_CONFIG="$R/etc/wasp/wasp.conf" WASP_DATA_DIR="$R/var/lib/wasp" "$R/opt/wasp/wasp" password admin@a.test >/dev/null 2>&1'
check "audit kept at log level warn" 'sleep 1; grep -q "^level = \"warn\"" "$R/etc/wasp/wasp.conf" && grep -q "\"by\":\"admin socket\",\"action\":\"password_reset_by_operator\"" "$R/var/lib/wasp/audit.log"'
check "audit file wasp's, 600" '[ "$(stat -c "%U %a" "$R/var/lib/wasp/audit.log")" = "wasp 600" ]'
check "sign-in page" '[ "$(curl -s -o /dev/null -w "%{http_code}" -H "Host: a.test" -H "X-Forwarded-For: 192.0.2.1" -H "X-Forwarded-Proto: https" http://127.0.0.1:$PORT/sign-in)" != 403 ]'
echo "== systemd: again"
"${sd[@]}" install --domain a.test --admin admin@a.test --listen 127.0.0.1:$PORT --yes; want 0 $?
echo "== systemd: upgrade (finds the service by itself)"
cp "$TARBALL" "$TARBALL.sha256" "$T/"
( cd "$T" && WASP_INSTALL_ROOT="$R" PATH="$S:$PATH" "$R/opt/wasp/wasp" upgrade "$T/$(basename "$TARBALL")" --dir "$R/opt/wasp" ); want 0 $?
check "previous kept, root's" '[ "$(stat -c %U "$R/opt/wasp/previous/wasp")" = root ]'
check "audit: upgraded" 'grep -q "\"action\":\"wasp_upgraded\"" "$R/var/lib/wasp/audit.log"'
check "database upgraded before the restart" 'grep -q "database: opened the database in" "$R/opt/wasp/install.log" && grep -q "^systemctl stop wasp" "$S/calls.log"'
check "serving after upgrade" '[ "$(curl -s -o /dev/null -w "%{http_code}" -H "Host: a.test" -H "X-Forwarded-For: 192.0.2.1" -H "X-Forwarded-Proto: https" http://127.0.0.1:$PORT/ready)" = 200 ]'
echo "== systemd: as root, the site refuses"
( cd "$R/opt/wasp" && WASP_CONFIG="$R/etc/wasp/wasp.conf" ./wasp 2>&1 | tail -1 )
echo "== systemd: uninstall"
"${sd[@]}" uninstall --yes; want 0 $?
check "stopped" '! pgrep -u wasp -x wasp >/dev/null'
check "unit gone" '[ ! -e "$R/etc/systemd/system/wasp.service" ]'
check "data kept" '[ -d "$R/var/lib/wasp/nex" ]'
echo "-- wasp.log tail"; tail -3 "$S/wasp.log" | cut -c1-160

echo "== clean up"
pkill -u wasp -x wasp 2>/dev/null
[ -n "$HAD_WASP" ] || { userdel wasp 2>/dev/null; groupdel wasp 2>/dev/null; }
rm -rf "${T:?}" "${APPDIR:?}"
[ -n "$MADE_ACCT" ] && userdel -r "$ACCT" 2>/dev/null
echo "FAILS=$FAILS"
[ "$FAILS" = 0 ]
