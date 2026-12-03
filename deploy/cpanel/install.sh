#!/bin/sh
# Puts the WASP page in cPanel's Jupiter theme, under Software. Run as root
# from this folder:
#
#   ./install.sh software        the icon for the accounts named, only them
#   ./install.sh --all           the icon for every account
#   ./install.sh --whm           the WHM page (root only, read-only), alone
#   ./install.sh --help          this text
#
# A new cPanel feature is on in every feature list, so the first install
# with accounts named switches the `wasp` feature off in every list (all
# but `disabled`) and on for each account named, for that account alone.
# New accounts don't get it.
#
# --all switches `wasp` on in every feature list and drops the per-account
# switches, so every account (new ones too) has the icon. It can be run at
# any time, after a first install for some accounts or as the first one.
# To take the icon away from the accounts of one package afterwards, untick
# WASP for its feature list in WHM's Feature Manager.
#
# Running it again with a newer package updates the page. Without --all the
# feature lists are left as they are then, and any account named gets the
# feature switched on.
#
# --whm puts WHM > Plugins > WASP in place: every install on the server in
# one table, for root, changing nothing. It touches no account and no
# feature list, and the account icon never brings it by itself. What was
# there before is copied to /root/wasp-whm-backups/ first.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
theme=jupiter
root=/usr/local/cpanel/base/frontend/$theme
lists=/var/cpanel/features
users=/var/cpanel/users

usage() { sed -n '2,28p' "$0" | sed 's/^# \{0,1\}//'; }
all=no
case "${1:-}" in
    -h | --help) usage; exit 0 ;;
    --all) all=yes; shift; [ $# = 0 ] || { echo "--all takes no accounts"; exit 64; } ;;
    --whm)
        shift
        [ $# = 0 ] || { echo "--whm takes no accounts"; exit 64; }
        [ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
        # WASP_INSTALL_ROOT: a made-up server, for trying it out.
        R=${WASP_INSTALL_ROOT:-}
        docroot=$R/usr/local/cpanel/whostmgr/docroot
        [ -d "$docroot/cgi" ] || { echo "no $docroot/cgi: is this a WHM server?"; exit 1; }
        for f in wasp whm/wasp.cgi whm/wasp.svg whm/wasp-whm.conf; do
            [ -f "$here/$f" ] || { echo "no $f beside this script"; exit 1; }
        done
        backup=$R/root/wasp-whm-backups/$(date +%Y%m%d-%H%M%S)
        mkdir -p "$backup"
        ls -la "$R/var/cpanel/apps" > "$backup/apps.txt" 2>&1 || true
        [ -d "$docroot/cgi/wasp" ] && cp -a "$docroot/cgi/wasp" "$backup/cgi-wasp"
        [ -f "$R/usr/local/libexec/wasp-whm" ] && cp -a "$R/usr/local/libexec/wasp-whm" "$backup/"
        echo "backed up to $backup"
        # The binary lives outside WHM's docroot, where nothing serves it,
        # and every account may run it: the page reads each account by
        # running it as that account.
        # Folders that are there already keep their owner and mode.
        for d in "$docroot/cgi/wasp" "$docroot/addon_plugins" "$R/usr/local/libexec"; do
            [ -d "$d" ] || install -d -o root -g root -m 755 "$d"
        done
        install -o root -g root -m 755 "$here/wasp" "$R/usr/local/libexec/wasp-whm.new"
        mv -f "$R/usr/local/libexec/wasp-whm.new" "$R/usr/local/libexec/wasp-whm"
        install -o root -g root -m 755 "$here/whm/wasp.cgi" "$docroot/cgi/wasp/wasp.cgi.new"
        mv -f "$docroot/cgi/wasp/wasp.cgi.new" "$docroot/cgi/wasp/wasp.cgi"
        install -o root -g root -m 644 "$here/whm/wasp.svg" "$docroot/addon_plugins/wasp.svg"
        "$R/usr/local/cpanel/bin/register_appconfig" "$here/whm/wasp-whm.conf"
        echo "installed: WHM > Plugins > WASP ($docroot/cgi/wasp/wasp.cgi)"
        exit 0
        ;;
    -*) echo "unknown option $1"; usage; exit 64 ;;
esac
[ "$all" = yes ] || [ $# -gt 0 ] || { usage; exit 64; }
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
[ -d "$root" ] || { echo "no $root: is this a cPanel server with the $theme theme?"; exit 1; }
[ -x "$here/wasp" ] || { echo "no wasp binary beside this script"; exit 1; }
for account in "$@"; do
    [ -f "$users/$account" ] || { echo "no cPanel account $account"; exit 1; }
done

# A WHM API call that must succeed.
whm() {
    out=$(/usr/local/cpanel/bin/whmapi1 --output=json "$@") || true
    case $out in
        *'"result":1'*) ;;
        *) echo "whmapi1 $1 failed: $out"; exit 1 ;;
    esac
}
# Each feature list but `disabled`, whose entries turn a feature off for all.
each_list() {
    for list in "$lists"/*; do
        name=$(basename "$list")
        [ -f "$list" ] && [ "$name" != disabled ] || continue
        "$@" "$name"
    done
}
switch() {
    whm update_featurelist featurelist="$2" wasp="$1"
    [ "$1" = 1 ] && echo "feature list $2: wasp on" || echo "feature list $2: wasp off"
}

first=yes
[ -e /usr/local/cpanel/whostmgr/addonfeatures/wasp ] && first=no

install -d -o root -g root -m 755 "$root/wasp"
install -o root -g root -m 755 "$here/wasp" "$root/wasp/index.live.cgi.new"
mv -f "$root/wasp/index.live.cgi.new" "$root/wasp/index.live.cgi"
/usr/local/cpanel/scripts/install_plugin "$here/wasp-plugin.tar.gz" --theme "$theme"

if [ "$all" = yes ]; then
    each_list switch 1
    # The lists give it to everyone now: the per-account switches go.
    for file in $(grep -l '^FEATURE-WASP=' "$users"/* 2>/dev/null || true); do
        account=$(basename "$file")
        whm remove_override_features_for_user user="$account" features='["wasp"]'
        echo "account $account: its own switch dropped"
    done
    echo "installed: cPanel > Software > WASP for every account ($root/wasp/index.live.cgi)"
    exit 0
fi
[ "$first" = yes ] && each_list switch 0
for account in "$@"; do
    whm add_override_features_for_user user="$account" features='{"wasp":1}'
    echo "account $account: wasp on"
done
echo "installed: cPanel > Software > WASP ($root/wasp/index.live.cgi)"
