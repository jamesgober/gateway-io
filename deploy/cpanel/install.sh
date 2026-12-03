#!/bin/sh
# Puts the WASP page in cPanel's Jupiter theme and adds its icon to every
# account's cPanel (under Software). Run as root from this folder:
#   ./install.sh
# Running it again with a newer package updates the page.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
theme=jupiter
root=/usr/local/cpanel/base/frontend/$theme
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }
[ -d "$root" ] || { echo "no $root: is this a cPanel server with the $theme theme?"; exit 1; }
[ -x "$here/wasp" ] || { echo "no wasp binary beside this script"; exit 1; }
install -d -o root -g root -m 755 "$root/wasp"
install -o root -g root -m 755 "$here/wasp" "$root/wasp/index.live.cgi.new"
mv -f "$root/wasp/index.live.cgi.new" "$root/wasp/index.live.cgi"
/usr/local/cpanel/scripts/install_plugin "$here/wasp-plugin.tar.gz" --theme "$theme"
echo "installed: cPanel > Software > WASP ($root/wasp/index.live.cgi)"
