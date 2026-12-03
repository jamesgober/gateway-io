#!/usr/bin/env bash
# The WHM page on a made-up server: cPanel's account files under
# WASP_INSTALL_ROOT, real Linux accounts with WASP installs in their homes,
# and stand-ins for WHM's Perl modules and register_appconfig. It checks
# that each account is read as that account and nothing of root's leaks
# into the page, that a hung install costs its probe's time and no more,
# that only root gets the page and only by GET, and that install.sh --whm
# and uninstall.sh --whm put it in place and take it away. Every check that
# fails is counted, and the run fails if any did.
#
# Usage (root): dev/ci/rehearse-whm.sh <folder with the bundle and its .sha256>
# Needs: perl, python3, runuser.
set -u
DIST="$(cd "${1:?the folder with the bundle}" && pwd)"
TARBALL="$(ls "$DIST"/wasp-*.tar.gz | head -1)"
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
T=/srv/wasp-whm-test
R="$T/root"
export WASP_INSTALL_ROOT="$R"
USERS="wwhm-ann wwhm-bob wwhm-cat wwhm-dan wwhm-eve"
MADE=
HELD=

FAILS=0
check() { if eval "$2"; then echo "ok    $1"; else echo "FAIL  $1"; FAILS=$((FAILS+1)); fi; }
cleanup() {
    for p in $HELD; do kill "$p" 2>/dev/null; done
    for u in $MADE; do userdel -r "$u" >/dev/null 2>&1; done
    rm -rf "${T:?}"
}
trap cleanup EXIT

rm -rf "${T:?}"
mkdir -p "$T/bundle" "$T/perl/Whostmgr"
chmod 755 "$T"
tar -xzf "$TARBALL" -C "$T/bundle" || exit 1
WASP="$(ls "$T"/bundle/*/wasp | head -1)"
for u in $USERS; do
    id "$u" >/dev/null 2>&1 || { useradd -m -s /bin/bash "$u" && MADE="$MADE $u"; }
done

# A file only root may read: its text must never reach the page.
SECRET="$T/secret.txt"
WORD="ROOTONLY-$(head -c 9 /dev/urandom | base64 | tr -d '/+=')"
echo "$WORD" > "$SECRET"
chmod 600 "$SECRET"

########## cPanel's own files ##########
mkdir -p "$R/etc" "$R/var/cpanel/users" "$R/var/cpanel/apps" \
    "$R/usr/local/cpanel/whostmgr/docroot/cgi" "$R/usr/local/cpanel/bin"
: > "$R/etc/trueuserowners"
: > "$R/etc/trueuserdomains"
for u in $USERS; do
    owner=root; [ "$u" = wwhm-bob ] && owner=res1
    echo "$u: $owner" >> "$R/etc/trueuserowners"
    echo "${u#wwhm-}.test: $u" >> "$R/etc/trueuserdomains"
    echo "PLAN=default" > "$R/var/cpanel/users/$u"
done
echo "SUSPENDED=1" >> "$R/var/cpanel/users/wwhm-dan"

# install <account> <folder> <wasp.conf text>
install_at() {
    local home dir
    home="$(getent passwd "$1" | cut -d: -f6)"
    dir="$home/$2"
    rm -rf "${dir:?}"
    mkdir -p "$dir/data"
    cp "$WASP" "$dir/wasp"
    printf '%s' "$3" > "$dir/wasp.conf"
    chown -R "$1:$1" "$dir"
}
# A socket that takes a connection and never answers, as the account.
hang() {
    runuser -u "$1" -- python3 -c '
import socket, sys, time, os
p = sys.argv[1]
try: os.unlink(p)
except OSError: pass
s = socket.socket(socket.AF_UNIX); s.bind(p); s.listen(16)
held = []
while True:
    c, _ = s.accept(); held.append(c)
' "$2" </dev/null >/dev/null 2>&1 &
    HELD="$HELD $!"
}

CONF_ANN='[site]
hosts = ["ann.test"]

[admin]
socket = "admin.sock"

# >>> app chat wchat 1.3.0: put here by wasp app
[host.chat]
hosts = ["chat.ann.test"]
# <<< app chat
'
install_at wwhm-ann wasp "$CONF_ANN"
hang wwhm-ann /home/wwhm-ann/wasp/admin.sock

# bob: wasp.conf is a link to the root-only file, and so is a hard-linked
# audit file and an app file.
install_at wwhm-bob wasp '[site]
hosts = ["bob.test"]
'
ln -sf "$SECRET" /home/wwhm-bob/wasp/wasp.conf
mkdir -p /home/wwhm-bob/wasp/data/audit /home/wwhm-bob/wasp/apps/chat
ln "$SECRET" /home/wwhm-bob/wasp/data/audit/audit.log 2>/dev/null || cp "$SECRET" /home/wwhm-bob/wasp/data/audit/audit.log
ln "$SECRET" /home/wwhm-bob/wasp/apps/chat/manifest 2>/dev/null || cp "$SECRET" /home/wwhm-bob/wasp/apps/chat/manifest

# cat: a folder that isn't an install.
mkdir -p /home/wwhm-cat/notes && chown wwhm-cat:wwhm-cat /home/wwhm-cat/notes

# dan: suspended, an install that isn't running.
install_at wwhm-dan site '[site]
hosts = ["dan.test"]
'

# eve: three installs whose sockets never answer: her probe runs out of
# time and is killed.
for n in one two three; do
    install_at wwhm-eve "$n" "[site]
hosts = [\"$n.eve.test\"]

[admin]
socket = \"admin.sock\"
"
    hang wwhm-eve "/home/wwhm-eve/$n/admin.sock"
done
sleep 1

########## wasp whm ##########
echo "== the probe refuses root, and runs as the account"
"$WASP" whm probe /home/wwhm-ann >/dev/null 2>&1
check "probe as root refused" '[ $? = 77 ]'
said="$(runuser -u wwhm-ann -- "$WASP" whm probe /home/wwhm-ann)"
check "probe says the account's uid" 'echo "$said" | grep -q "\"uid\":$(id -u wwhm-ann)"'
said="$(runuser -u wwhm-bob -- "$WASP" whm probe /home/wwhm-bob)"
check "probe of the linked wasp.conf has no secret" '! echo "$said" | grep -q "$WORD"'
runuser -u wwhm-ann -- "$WASP" whm list >/dev/null 2>&1
check "list as an account refused" '[ $? = 77 ]'

echo "== the list, as root"
start=$(date +%s%N)
"$WASP" whm list > "$T/page.html"
rc=$?
took=$(( ($(date +%s%N) - start) / 1000000 ))
echo "took ${took} ms"
sed 's/<\/tr>/\n/g; s/<br>/ | /g; s/<script>.*<\/script>//; s/<[^>]*>/ /g; s/&middot;/-/g; s/  */ /g' "$T/page.html" | grep -v '^\s*$'
check "list exits 0" '[ $rc = 0 ]'
check "a hung install costs its probe's 5 s, no more" '[ $took -lt 9000 ]'
check "the secret is nowhere in the page" '! grep -q "$WORD" "$T/page.html"'
check "ann's install, stopped (its socket never answers)" 'grep -q "/home/wwhm-ann/wasp" "$T/page.html" && grep -q "stopped" "$T/page.html"'
check "ann's app bundle" 'grep -q "wchat 1.3.0 (chat)" "$T/page.html"'
check "bob's wasp.conf can't be read" 'grep -q "wasp.conf can.t be read" "$T/page.html"'
check "bob's owner" 'grep -q "owner res1" "$T/page.html"'
check "dan suspended" 'grep -q "suspended" "$T/page.html"'
check "cat has no install row" '! grep -q "/home/wwhm-cat" "$T/page.html"'
check "eve's check timed out" 'grep -q "gave no answer within 5 s" "$T/page.html"'
check "no probe ran as anyone else" '! grep -q "not the account" "$T/page.html"'
check "it changes nothing: no form" '! grep -q "<form" "$T/page.html"'
check "the summary" 'grep -q "3 installs on 3 accounts" "$T/page.html"'

########## the CGI, installed by install.sh --whm ##########
echo "== install.sh --whm"
(cd "$REPO" && bash deploy/cpanel-plugin.sh "$WASP" rehearsal "$T/pkg" >/dev/null) || exit 1
tar -xzf "$T/pkg/wasp-cpanel-rehearsal.tar.gz" -C "$T/pkg"
PKG="$T/pkg/wasp-cpanel-rehearsal"
cat > "$R/usr/local/cpanel/bin/register_appconfig" <<X
#!/bin/sh
echo "register \$*" >> "$T/calls.log"
cp "\$1" "$R/var/cpanel/apps/"
X
cat > "$R/usr/local/cpanel/bin/unregister_appconfig" <<X
#!/bin/sh
echo "unregister \$*" >> "$T/calls.log"
rm -f "$R/var/cpanel/apps/\$1.conf"
X
chmod 755 "$R/usr/local/cpanel/bin/register_appconfig" "$R/usr/local/cpanel/bin/unregister_appconfig"
mkdir -p "$R/usr/local/libexec" && chmod 711 "$R/usr/local/libexec"
(cd "$PKG" && ./install.sh --whm)
check "install.sh --whm exits 0" '[ $? = 0 ]'
check "a folder that was there keeps its mode" '[ "$(stat -c %a "$R/usr/local/libexec")" = 711 ]'
CGI="$R/usr/local/cpanel/whostmgr/docroot/cgi/wasp"
BIN="$R/usr/local/libexec/wasp-whm"
check "wasp-whm is root's, 755, outside the docroot" '[ "$(stat -c "%U %a" "$BIN")" = "root 755" ]'
check "wasp.cgi is root's, 755" '[ "$(stat -c "%U %a" "$CGI/wasp.cgi")" = "root 755" ]'
check "nothing else in the cgi folder" '[ "$(ls "$CGI")" = wasp.cgi ]'
check "the icon" '[ -f "$R/usr/local/cpanel/whostmgr/docroot/addon_plugins/wasp.svg" ]'
check "registered" '[ -f "$R/var/cpanel/apps/wasp-whm.conf" ] && grep -q "acls=all" "$R/var/cpanel/apps/wasp-whm.conf"'
check "a backup first" '[ -f "$(ls -d "$R"/root/wasp-whm-backups/*/apps.txt | head -1)" ]'

# WHM's modules, stood in for: root or not by FAKE_HASROOT, and a frame.
cat > "$T/perl/Whostmgr/ACLS.pm" <<'X'
package Whostmgr::ACLS;
sub init_acls { 1 }
sub hasroot { $ENV{FAKE_HASROOT} ? 1 : 0 }
1;
X
cat > "$T/perl/Whostmgr/HTMLInterface.pm" <<'X'
package Whostmgr::HTMLInterface;
sub defheader { print "<!-- whm header -->\n" }
sub deffooter { print "<!-- whm footer -->\n" }
1;
X
cgi() { env PERL5LIB="$T/perl" "$@" perl "$CGI/wasp.cgi"; }
out="$(cgi FAKE_HASROOT=0 REQUEST_METHOD=GET)"
check "a reseller gets 403" 'echo "$out" | head -1 | grep -q "^Status: 403"'
out="$(cgi FAKE_HASROOT=1 REQUEST_METHOD=POST)"
check "a POST gets 405" 'echo "$out" | head -1 | grep -q "^Status: 405"'
out="$(cgi FAKE_HASROOT=1 REQUEST_METHOD=GET)"
check "root gets the page in WHM's frame" 'echo "$out" | grep -q "whm header" && echo "$out" | grep -q "3 installs on 3 accounts" && echo "$out" | grep -q "whm footer"'
check "the secret is nowhere in the CGI's page" '! echo "$out" | grep -q "$WORD"'

echo "== uninstall.sh --whm"
(cd "$PKG" && ./uninstall.sh --whm)
check "uninstall.sh --whm exits 0" '[ $? = 0 ]'
check "the page is gone" '[ ! -e "$CGI" ] && [ ! -e "$BIN" ] && [ ! -e "$R/usr/local/cpanel/whostmgr/docroot/addon_plugins/wasp.svg" ]'
check "unregistered" '[ ! -f "$R/var/cpanel/apps/wasp-whm.conf" ] && grep -q "unregister wasp-whm" "$T/calls.log"'
check "the installs are untouched" '[ -x /home/wwhm-ann/wasp/wasp ] && [ -f /home/wwhm-dan/site/wasp.conf ]'

echo
if [ "$FAILS" = 0 ]; then echo "WHM REHEARSAL PASSED"; else echo "WHM REHEARSAL FAILED: $FAILS"; exit 1; fi
