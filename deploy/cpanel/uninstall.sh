#!/bin/sh
# Takes the WASP icon out of cPanel and removes its page. Run as root from
# this folder: ./uninstall.sh. The accounts' WASP installs are not touched.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
theme=jupiter
root=/usr/local/cpanel/base/frontend/$theme
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
/usr/local/cpanel/scripts/uninstall_plugin "$here/wasp-plugin.tar.gz" --theme "$theme"
rm -rf "${root:?}/wasp"
echo "removed"
