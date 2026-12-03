#!/bin/sh
# Takes the WASP icon out of cPanel and removes its page. Run as root from
# this folder: ./uninstall.sh. The accounts' WASP installs are not touched.
# ./uninstall.sh --whm takes the WHM page away instead, and nothing else.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
theme=jupiter
root=/usr/local/cpanel/base/frontend/$theme
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
if [ "${1:-}" = --whm ]; then
    R=${WASP_INSTALL_ROOT:-}
    docroot=$R/usr/local/cpanel/whostmgr/docroot
    [ -f "$R/var/cpanel/apps/wasp-whm.conf" ] && "$R/usr/local/cpanel/bin/unregister_appconfig" wasp-whm
    rm -rf "${docroot:?}/cgi/wasp"
    rm -f "$docroot/addon_plugins/wasp.svg" "$R/usr/local/libexec/wasp-whm"
    echo "removed: WHM > Plugins > WASP"
    exit 0
fi
# The accounts that had the feature switched on for themselves.
for file in $(grep -l '^FEATURE-WASP=' /var/cpanel/users/* 2>/dev/null || true); do
    account=$(basename "$file")
    /usr/local/cpanel/bin/whmapi1 --output=json remove_override_features_for_user \
        user="$account" features='["wasp"]' >/dev/null
    echo "account $account: override removed"
done
/usr/local/cpanel/scripts/uninstall_plugin "$here/wasp-plugin.tar.gz" --theme "$theme"
rm -rf "${root:?}/wasp"
echo "removed"
