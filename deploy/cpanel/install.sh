#!/bin/sh
# Puts the WASP page in cPanel's Jupiter theme, under Software, for the
# accounts named. Run as root from this folder:
#   ./install.sh software
# The first install switches the `wasp` feature off in every feature list
# (a new feature is otherwise on for every account), then on for each
# account named, for that account only. Running it again with a newer
# package updates the page and leaves the feature lists as they are; name
# an account again to switch it on for that one too.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
theme=jupiter
root=/usr/local/cpanel/base/frontend/$theme
lists=/var/cpanel/features
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
[ -d "$root" ] || { echo "no $root: is this a cPanel server with the $theme theme?"; exit 1; }
[ -x "$here/wasp" ] || { echo "no wasp binary beside this script"; exit 1; }
for account in "$@"; do
    [ -f "/var/cpanel/users/$account" ] || { echo "no cPanel account $account"; exit 1; }
done

# A WHM API call that must succeed.
whm() {
    out=$(/usr/local/cpanel/bin/whmapi1 --output=json "$@") || true
    case $out in
        *'"result":1'*) ;;
        *) echo "whmapi1 $1 failed: $out"; exit 1 ;;
    esac
}

first=yes
[ -e /usr/local/cpanel/whostmgr/addonfeatures/wasp ] && first=no

install -d -o root -g root -m 755 "$root/wasp"
install -o root -g root -m 755 "$here/wasp" "$root/wasp/index.live.cgi.new"
mv -f "$root/wasp/index.live.cgi.new" "$root/wasp/index.live.cgi"
/usr/local/cpanel/scripts/install_plugin "$here/wasp-plugin.tar.gz" --theme "$theme"

if [ "$first" = yes ]; then
    # Every list but `disabled`, whose entries turn a feature off for all.
    for list in "$lists"/*; do
        name=$(basename "$list")
        [ -f "$list" ] && [ "$name" != disabled ] || continue
        whm update_featurelist featurelist="$name" wasp=0
        echo "feature list $name: wasp off"
    done
fi
for account in "$@"; do
    whm add_override_features_for_user user="$account" features='{"wasp":1}'
    echo "account $account: wasp on"
done
echo "installed: cPanel > Software > WASP ($root/wasp/index.live.cgi)"
