#!/bin/sh
# Puts the WASP page in cPanel's Jupiter theme, under Software. Run as root
# from this folder:
#
#   ./install.sh software        the icon for the accounts named, only them
#   ./install.sh --all           the icon for every account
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
set -eu
here=$(cd "$(dirname "$0")" && pwd)
theme=jupiter
root=/usr/local/cpanel/base/frontend/$theme
lists=/var/cpanel/features
users=/var/cpanel/users

usage() { sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; }
all=no
case "${1:-}" in
    -h | --help) usage; exit 0 ;;
    --all) all=yes; shift; [ $# = 0 ] || { echo "--all takes no accounts"; exit 64; } ;;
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
