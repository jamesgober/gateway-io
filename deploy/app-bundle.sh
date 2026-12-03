#!/usr/bin/env bash
# Builds an app bundle: deploy/app-bundle.sh <wasp binary> <app> <seed file> <out folder>
# The app's source is apps/<app>/ (its `app` file, config/, seeds/,
# migrations/); its theme is themes/<theme>/ at the top of the repository.
set -euo pipefail
wasp=$1 app=$2 key=$3 out=$4
src="apps/$app"
theme=$(awk '$1 == "theme" { print $2 }' "$src/app")
version=$(awk '$1 == "version" { print $2 }' "$src/app")
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
cp -R "$src"/. "$stage"/
mkdir -p "$stage/themes"
cp -R "themes/$theme" "$stage/themes/$theme"
mkdir -p "$out"
"$wasp" app pack "$stage" "$out/$app-$version.wasp" --key "$key"
