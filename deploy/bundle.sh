#!/usr/bin/env bash
# Packs a wasp release for a cPanel host: the static binary, the theme, the
# start shim, the deploy notes, the example configuration, and the systemd
# and launchd files for a server you run yourself, in
# wasp-<name>-x86_64-linux-musl.tar.gz, with its .sha256 beside it.
#
# Usage: deploy/bundle.sh <path to the built wasp binary> <name> <output folder>
# Run it from the repository's root.
set -eu
BIN="${1:?the built wasp binary}"
NAME="wasp-${2:?a name, such as the commit}-x86_64-linux-musl"
OUT="${3:?an output folder}"
[ -x "$BIN" ] || { echo "not an executable: $BIN" >&2; exit 1; }
[ -f deploy/wasp.conf.example ] || { echo "run from the repository's root" >&2; exit 1; }
# A name that is a commit must be the commit the binary says it was built
# from (`GIT_COMMIT` at build time), so a stale build is never packed under
# a new name.
NAMED="$2"
if printf '%s' "$NAMED" | grep -Eq '^[0-9a-f]{7,40}$'; then
    BUILT="$("$BIN" --version 2>/dev/null | sed -n 's/^wasp .* (\([0-9a-f]\{7,40\}\))$/\1/p')"
    if [ -z "$BUILT" ] || { [ "${BUILT#"$NAMED"}" = "$BUILT" ] && [ "${NAMED#"$BUILT"}" = "$NAMED" ]; }; then
        echo "the binary is built from ${BUILT:-no named commit}, not $NAMED: build it with GIT_COMMIT=$NAMED" >&2
        exit 1
    fi
fi

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/$NAME/themes" "$OUT"
cp "$BIN" "$STAGE/$NAME/wasp"
chmod 755 "$STAGE/$NAME/wasp"
cp -R themes/default "$STAGE/$NAME/themes/default"
cp -R themes/wchat "$STAGE/$NAME/themes/wchat"
cp deploy/passenger/app.js "$STAGE/$NAME/app.js"
cp deploy/README.md "$STAGE/$NAME/DEPLOY.md"
cp deploy/CPANEL.md "$STAGE/$NAME/CPANEL.md"
cp deploy/BACKUP.md "$STAGE/$NAME/BACKUP.md"
cp deploy/wasp.conf.example "$STAGE/$NAME/wasp.conf.example"
mkdir -p "$STAGE/$NAME/service"
cp deploy/systemd/wasp.service "$STAGE/$NAME/service/wasp.service"
cp deploy/launchd/com.example.wasp.plist "$STAGE/$NAME/service/com.example.wasp.plist"

tar -C "$STAGE" -czf "$OUT/$NAME.tar.gz" "$NAME"
( cd "$OUT" && sha256sum "$NAME.tar.gz" > "$NAME.tar.gz.sha256" )
echo "$OUT/$NAME.tar.gz"
cat "$OUT/$NAME.tar.gz.sha256"
