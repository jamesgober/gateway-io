#!/usr/bin/env bash
# Fails when a change touches what an app bundle carries (apps/<app>/ or its
# theme, themes/<theme>/) without raising the app's version: a site runs
# the app it installed, so a change nobody packs as a new version never
# reaches it.
#
#     dev/ci/app-versions.sh <base ref>    e.g. origin/main
set -euo pipefail
base="${1:?the ref to compare with, such as origin/main}"
since="$(git merge-base "$base" HEAD)"
version() { awk '$1 == "version" { print $2 }'; }
status=0
for manifest in apps/*/app; do
    dir="$(dirname "$manifest")"
    app="$(basename "$dir")"
    theme="$(awk '$1 == "theme" { print $2 }' "$manifest")"
    now="$(version <"$manifest")"
    if ! before="$(git show "$since:$manifest" 2>/dev/null | version)" || [ -z "$before" ]; then
        echo "ok: $app $now is new"
        continue
    fi
    changed="$(git diff --name-only "$since" HEAD -- "$dir" ${theme:+"themes/$theme"} | grep -vx "$manifest" || true)"
    if [ -z "$changed" ]; then
        echo "ok: $app $now, nothing it carries changed"
        continue
    fi
    if [ "$now" != "$before" ] && [ "$(printf '%s\n%s\n' "$before" "$now" | sort -V | tail -n 1)" = "$now" ]; then
        echo "ok: $app $before -> $now"
        continue
    fi
    echo "FAILED: $app carries changed files but its version is still $before (raise it in $manifest):" >&2
    echo "$changed" | sed 's/^/  /' >&2
    status=1
done
exit "$status"
