#!/usr/bin/env bash
# Builds the cPanel plugin package:
#   deploy/cpanel-plugin.sh <wasp binary (static musl)> <version> <out folder>
# The package holds the binary (the page is wasp itself, run by cPanel as
# `index.live.cgi`), the plugin's install.json and icon, and the install
# and uninstall scripts.
set -euo pipefail
wasp=$1 version=$2 out=$3
name="wasp-cpanel-$version"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/$name" "$out"
cp "$wasp" "$stage/$name/wasp"
chmod 755 "$stage/$name/wasp"
cp deploy/cpanel/install.sh deploy/cpanel/uninstall.sh deploy/cpanel/README.md "$stage/$name/"
chmod 755 "$stage/$name/install.sh" "$stage/$name/uninstall.sh"
# The WHM page (install.sh --whm): its CGI, icon and AppConfig.
mkdir -p "$stage/$name/whm"
cp deploy/cpanel/whm/wasp.cgi deploy/cpanel/whm/wasp.svg deploy/cpanel/whm/wasp-whm.conf "$stage/$name/whm/"
chmod 755 "$stage/$name/whm/wasp.cgi"
chmod 644 "$stage/$name/whm/wasp.svg" "$stage/$name/whm/wasp-whm.conf"
tar --owner=0 --group=0 --numeric-owner -czf "$stage/$name/wasp-plugin.tar.gz" -C deploy/cpanel/plugin install.json wasp.svg
tar --owner=0 --group=0 --numeric-owner -czf "$out/$name.tar.gz" -C "$stage" "$name"
(cd "$out" && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
echo "$out/$name.tar.gz"
