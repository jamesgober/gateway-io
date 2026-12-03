#!/usr/bin/env bash
# Installs wasp on a made-up systemd host under WASP_INSTALL_ROOT (a
# stand-in systemctl that runs the real wasp as the user wasp), then puts
# wchat on it as an app bundle: signed, installed with its own admin,
# upgraded with a migration and seed content, and removed; then a profile
# written by hand is adopted by the bundle and upgraded. Bundles that
# were changed or signed by a key nobody trusts are refused. Every check
# that fails is counted, and the run fails if any did.
#
# Usage (root, from the repository's root):
#   dev/ci/rehearse-app.sh <folder with a wasp bundle built with `apps`>
set -u
DIST="$(cd "${1:?the folder with the bundle}" && pwd)"
TARBALL="$(ls "$DIST"/*.tar.gz | head -1)"
REPO="$(pwd)"
[ -f "$REPO/apps/wchat/app" ] || { echo "run from the repository's root"; exit 1; }
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
T=/srv/wasp-app-test
R="$T/systemd"; S="$T/stubs"; PORT=18311
HAD_WASP=; id wasp >/dev/null 2>&1 && HAD_WASP=1
rm -rf "${T:?}"
mkdir -p "$T/bundle" "$S" "$R/run/systemd/system" "$R/etc/systemd/system"
tar -xzf "$TARBALL" -C "$T/bundle" || exit 1
BUNDLE="$(dirname "$(ls "$T"/bundle/*/wasp | head -1)")"
PW="$(head -c 18 /dev/urandom | base64 | tr -d '/+=')x1A"
export WASP_NEW_PASSWORD="$PW"

want() { echo "rc=$2"; [ "$2" = "$1" ] || { echo "FAIL  exit $2, wanted $1"; FAILS=$((FAILS+1)); }; }
check() { if eval "$2"; then echo "ok    $1"; else echo "FAIL  $1"; FAILS=$((FAILS+1)); fi; }
code() { curl -s -o /dev/null -w "%{http_code}" -H "Host: $1" -H "X-Forwarded-For: 192.0.2.1" -H "X-Forwarded-Proto: https" "http://127.0.0.1:$PORT$2"; }
# Over plain http the session cookie (Secure, behind https) never comes
# back, so a form page answers 303 (the first visit's cookie check) when it
# is there and 404 when it is not.
FAILS=0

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
  restart) stop; start;;
  *) exit 1;;
esac
X
chmod +x "$S/systemctl"
sd=(env WASP_INSTALL_ROOT="$R" PATH="$S:$PATH" "$BUNDLE/wasp")
app=(env WASP_INSTALL_ROOT="$R" PATH="$S:$PATH" "$R/opt/wasp/wasp" app)
accounts() { runuser -u wasp -- env WASP_CONFIG="$R/etc/wasp/wasp.conf" WASP_DATA_DIR="$R/var/lib/wasp" "$R/opt/wasp/wasp" account list "" "$1" 2>/dev/null; }
CONF="$R/etc/wasp/wasp.conf"

echo "== a site to put the app on"
"${sd[@]}" install --domain a.test --admin admin@a.test --listen 127.0.0.1:$PORT --yes >/dev/null; want 0 $?
check "site serving" '[ "$(code a.test /ready)" = 200 ]'

echo "== the maker's key and the bundles"
K="$T/maker"; mkdir -p "$K"
"$BUNDLE/wasp" app key "$K/signing.key"; want 0 $?
check "key file 600" '[ "$(stat -c %a "$K/signing.key")" = 600 ]'
"$BUNDLE/wasp" app key "$K/signing.key" >/dev/null 2>&1; want 78 $?
"$BUNDLE/wasp" app key "$K/other.key" >/dev/null; want 0 $?
# Built from a copy at version 1.0.0, whatever the app's own version is,
# so the upgrades below go up from it.
S0="$T/src0"; mkdir -p "$S0/apps"; cp -R "$REPO/apps/wchat" "$S0/apps/wchat"; cp -R "$REPO/themes" "$REPO/deploy" "$S0/"
sed -i 's/^version .*/version 1.0.0/' "$S0/apps/wchat/app"
( cd "$S0" && deploy/app-bundle.sh "$BUNDLE/wasp" wchat "$K/signing.key" "$T/out" >/dev/null ); want 0 $?
B1="$T/out/wchat-1.0.0.wasp"
PUB="$(tar -xOf "$B1" signature | awk '{ print $2 }')"
check "bundle made, a plain tar" 'tar -tf "$B1" | grep -q "^themes/wchat/" && tar -tf "$B1" | grep -qx manifest'
# The same app signed by a key the site doesn't trust.
( cd "$S0" && deploy/app-bundle.sh "$BUNDLE/wasp" wchat "$K/other.key" "$T/out-other" >/dev/null ); want 0 $?
# A changed copy: one byte of the theme.
mkdir -p "$T/evil" && ( cd "$T/evil" && tar -xf "$B1" )
f="$(cd "$T/evil" && ls themes/wchat/pages/*.html | head -1)"; printf '<script>x</script>' >> "$T/evil/$f"
( cd "$T/evil" && tar -cf "$T/evil.wasp" manifest signature themes config )

echo "== refused before the key is trusted"
before="$(sha256sum "$CONF")"
"${app[@]}" install "$B1" --host chat.a.test; want 78 $?
check "nothing changed" '[ "$(sha256sum "$CONF")" = "$before" ] && [ ! -e "$R/opt/wasp/apps/wchat" ]'
printf '\n[apps]\nkeys = ["%s"]\n' "$PUB" >> "$CONF"
echo "== a changed bundle and another maker's are refused"
"${app[@]}" install "$T/evil.wasp" --host chat.a.test 2>&1 | tail -1; want 78 "${PIPESTATUS[0]}"
"${app[@]}" install "$T/out-other/wchat-1.0.0.wasp" --host chat.a.test 2>&1 | tail -1; want 78 "${PIPESTATUS[0]}"
check "still nothing" '[ ! -e "$R/opt/wasp/apps/wchat" ] && ! grep -q "app wchat" "$CONF"'

echo "== install"
"${app[@]}" install "$B1" --host chat.a.test --admin boss@chat.a.test; want 0 $?
echo "-- block"; sed -n '/^# >>> app wchat/,/^# <<< app wchat/p' "$CONF"
check "chat.a.test serves" '[ "$(code chat.a.test /ready)" = 200 ] && [ "$(code chat.a.test /)" = 200 ] && [ "$(code chat.a.test /sign-in)" = 303 ]'
check "a.test still serves" '[ "$(code a.test /ready)" = 200 ]'
check "wchat theme" 'curl -s -H "Host: chat.a.test" -H "X-Forwarded-For: 192.0.2.1" -H "X-Forwarded-Proto: https" "http://127.0.0.1:$PORT/" | grep -q "<title>[^<]*wchat</title>"'
check "sign-up open" '[ "$(code chat.a.test /register)" = 303 ]'
check "files root's, readable" '[ "$(stat -c "%U %a" "$R/opt/wasp/apps/wchat")" = "root 755" ] && [ "$(stat -c "%U %a" "$R/opt/wasp/apps/wchat/manifest")" = "root 644" ]'
check "wasp.conf still root:wasp 640" '[ "$(stat -c "%U %G %a" "$CONF")" = "root wasp 640" ]'
check "admin made in its realm" 'accounts wchat | grep -qx boss@chat.a.test'
check "admin recorded" 'grep -q "^admin = \"boss@chat.a.test\"" "$CONF"'
check "audit: app_installed" 'grep -q "\"action\":\"app_installed\"" "$R/var/lib/wasp/audit.log"'
"${app[@]}" list; want 0 $?
"${app[@]}" install "$B1" --host chat2.a.test 2>&1 | tail -1; want 78 "${PIPESTATUS[0]}"

echo "== upgrade to 1.1.0: a seed page, a migration, an operator's change kept"
U="$T/src-1.1"; rm -rf "$U"; cp -R "$REPO/apps/wchat" "$U"
sed -i 's/^version .*/version 1.1.0/' "$U/app"
mkdir -p "$U/seeds/pages" "$U/migrations"
printf 'title: Welcome\n\nHello from the bundle.\n' > "$U/seeds/pages/welcome.md"
printf 'remove account.avatar\n' > "$U/migrations/1.1.0.txt"
# The new version no longer has the setting; the migration takes the old
# value out of the block (the operator never changed it).
sed -i '/^\[account\]$/,/^avatar/d' "$U/config/host.toml"
mkdir -p "$T/src2/apps"; cp -R "$U" "$T/src2/apps/wchat"; cp -R "$REPO/themes" "$T/src2/themes"; cp -R "$REPO/deploy" "$T/src2/deploy"
( cd "$T/src2" && deploy/app-bundle.sh "$BUNDLE/wasp" wchat "$K/signing.key" "$T/out" >/dev/null ); want 0 $?
# The operator closes sign-up by hand, in the block.
sed -i '/^# >>> app wchat/,/^# <<< app wchat/ s/^register = true/register = false/' "$CONF"
"${app[@]}" upgrade "$T/out/wchat-1.1.0.wasp"; want 0 $?
check "operator's value kept" 'sed -n "/^# >>> app wchat/,/^# <<< app wchat/p" "$CONF" | grep -qx "register = false"'
check "migration applied" '! sed -n "/^# >>> app wchat/,/^# <<< app wchat/p" "$CONF" | grep -q "^avatar"'
check "version in the block" 'grep -q "^# >>> app wchat wchat 1.1.0:" "$CONF"'
check "seeded once" '[ "$(grep -c "^pages/welcome " "$R/var/lib/wasp/apps/wchat.seeded")" = 1 ] && [ "$(grep -c "^pages/help " "$R/var/lib/wasp/apps/wchat.seeded")" = 1 ]'
check "sign-up closed" '[ "$(code chat.a.test /register)" = 404 ]'
check "previous kept" '[ -f "$R/opt/wasp/apps/wchat.previous/manifest" ]'
check "audit: app_upgraded" 'grep -q "\"action\":\"app_upgraded\"" "$R/var/lib/wasp/audit.log"'
"${app[@]}" upgrade "$T/out/wchat-1.1.0.wasp" 2>&1 | tail -1; want 78 "${PIPESTATUS[0]}"
"${app[@]}" upgrade "$B1" 2>&1 | tail -1; want 78 "${PIPESTATUS[0]}"

echo "== upgrade to 1.2.0: an untouched page follows the app, an edited one is kept"
# The admin edits Welcome through the editor; Help is left alone.
site() { SITE_PASSWORD="$PW" SITE_SCHEME=https python3 "$REPO/dev/ci/site.py" "http://chat.a.test:$PORT" "$@" \
  --header "X-Forwarded-For: 192.0.2.1" --header "X-Forwarded-Proto: https"; }
page() { curl -s -H "Host: chat.a.test" -H "X-Forwarded-For: 192.0.2.1" -H "X-Forwarded-Proto: https" "http://127.0.0.1:$PORT/$1"; }
J="$T/jar.json"
site sign-in boss@chat.a.test --jar "$J"; want 0 $?
site save-page welcome Welcome "Our own words." --jar "$J"; want 0 $?
check "the edit shows" 'page welcome | grep -q "Our own words."'
U2="$T/src-1.2"; rm -rf "$U2"; mkdir -p "$U2/apps"; cp -R "$U" "$U2/apps/wchat"; cp -R "$REPO/themes" "$REPO/deploy" "$U2/"
sed -i 's/^version .*/version 1.2.0/' "$U2/apps/wchat/app"
printf 'title: Welcome\n\nHello again from the bundle.\n' > "$U2/apps/wchat/seeds/pages/welcome.md"
printf '\nRehearsal: the new help.\n' >> "$U2/apps/wchat/seeds/pages/help.md"
( cd "$U2" && deploy/app-bundle.sh "$BUNDLE/wasp" wchat "$K/signing.key" "$T/out" >/dev/null ); want 0 $?
"${app[@]}" upgrade "$T/out/wchat-1.2.0.wasp" > "$T/up-1.2.txt" 2>&1; want 0 $?
cat "$T/up-1.2.txt"
check "the output names the kept page" 'grep -qx "kept      your edited page: welcome" "$T/up-1.2.txt"'
check "the output names the followed page" 'grep -q "^updated   page help" "$T/up-1.2.txt"'
check "the edited page kept" 'page welcome | grep -q "Our own words." && ! page welcome | grep -q "Hello again"'
check "the untouched page follows" 'page help | grep -q "Rehearsal: the new help."'

echo "== remove"
"${app[@]}" remove wchat; want 0 $?
check "block gone" '! grep -q "app wchat" "$CONF"'
check "a.test serves" '[ "$(code a.test /ready)" = 200 ]'
check "chat.a.test no longer" '[ "$(code chat.a.test /)" = 421 ]'
check "files kept aside" '[ -f "$R/opt/wasp/apps/wchat.removed/manifest" ] && [ ! -e "$R/opt/wasp/apps/wchat" ]'
check "data kept" '[ -d "$R/var/lib/wasp/nex" ]'
check "audit: app_removed" 'grep -q "\"action\":\"app_removed\"" "$R/var/lib/wasp/audit.log"'
"${app[@]}" list; want 0 $?

echo "== adopt a profile written by hand"
# As a site set up before apps had it: the profile's tables by hand,
# and a value the operator changed.
cat >> "$CONF" <<'X'

[host.wchat]
hosts = ["chat.a.test"]
name = "wchat"
realm = "wchat"
theme = "themes/wchat"
register = false

[host.wchat.chat]
lobby = "The chatroom"

[host.wchat.account]
avatar = true
X
"$S/systemctl" restart
for _ in $(seq 40); do [ "$(code chat.a.test /ready)" = 200 ] && break; sleep 0.5; done
check "the hand-written profile serves" '[ "$(code chat.a.test /ready)" = 200 ] && [ "$(code chat.a.test /register)" = 404 ]'
before="$(sha256sum "$CONF")"
"${app[@]}" adopt "$B1" --check | tail -4; want 0 "${PIPESTATUS[0]}"
check "--check changed nothing" '[ "$(sha256sum "$CONF")" = "$before" ] && [ ! -e "$R/opt/wasp/apps/wchat" ]'
"${app[@]}" adopt "$B1"; want 0 $?
echo "-- block"; sed -n '/^# >>> app wchat/,/^# <<< app wchat/p' "$CONF"
blk() { sed -n '/^# >>> app wchat/,/^# <<< app wchat/p' "$CONF"; }
check "one block, 1.0.0" '[ "$(grep -c "^\[host.wchat" "$CONF")" = "$(blk | grep -c "^\[host.wchat")" ] && grep -q "^# >>> app wchat wchat 1.0.0:" "$CONF"'
check "values kept" 'blk | grep -qx "register = false" && blk | grep -qx "hosts = \[\"chat.a.test\"\]" && blk | grep -qx "avatar = true" && blk | grep -qx "lobby = \"The chatroom\""'
check "theme from the bundle" 'blk | grep -q "^theme = \".*/apps/wchat/themes/wchat\"$"'
check "still serves, sign-up still closed" '[ "$(code chat.a.test /ready)" = 200 ] && [ "$(code chat.a.test /register)" = 404 ] && [ "$(code a.test /ready)" = 200 ]'
check "admin still in its realm" 'accounts wchat | grep -qx boss@chat.a.test'
check "audit: app_adopted" 'grep -q "\"action\":\"app_adopted\"" "$R/var/lib/wasp/audit.log"'
"${app[@]}" list | grep -q "^wchat  wchat 1.0.0"; want 0 $?
"${app[@]}" adopt "$B1" 2>&1 | tail -1; want 78 "${PIPESTATUS[0]}"
"${app[@]}" upgrade "$T/out/wchat-1.1.0.wasp"; want 0 $?
check "after the upgrade: changed values kept" 'blk | grep -qx "register = false" && blk | grep -qx "hosts = \[\"chat.a.test\"\]" && grep -q "^# >>> app wchat wchat 1.1.0:" "$CONF"'
check "the migration applied" '! blk | grep -q "^avatar"'

echo "-- wasp.log tail"; tail -3 "$S/wasp.log" | cut -c1-200
echo "== clean up"
"${sd[@]}" uninstall --yes >/dev/null
pkill -u wasp -x wasp 2>/dev/null
[ -n "$HAD_WASP" ] || { userdel wasp 2>/dev/null; groupdel wasp 2>/dev/null; }
rm -rf "${T:?}"
echo "FAILS=$FAILS"
[ "$FAILS" = 0 ]
