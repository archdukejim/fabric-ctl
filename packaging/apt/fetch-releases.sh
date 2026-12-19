#!/bin/bash
# -----------------------------------------------------------------------
# Download the package of every full release from 0.8.0 (the first that
# upgrades in place, 2.1.1.61), for the apt repository's `stable` suite
# (manual 1.3.1.2, 2.1.3.7). Hosts may be pinned to any of them, so a release
# whose package is missing, or is not of its own version, stops the publish.
#
#   GH_TOKEN=<token> GITHUB_REPOSITORY=<owner/name> \
#     packaging/apt/fetch-releases.sh <folder>
#
# Needs: gh, dpkg. Pre-releases (the candidates) are never taken.
# -----------------------------------------------------------------------
set -euo pipefail
TO="${1:?usage: fetch-releases.sh <folder>}"
: "${GITHUB_REPOSITORY:?the repository, owner/name}"
FIRST="0.8.0"
mkdir -p "$TO"

# on its own line, so a failed listing stops the script
tags="$(gh release list --repo "$GITHUB_REPOSITORY" --limit 1000 --json tagName,isPrerelease \
        --jq '.[] | select(.isPrerelease | not) | .tagName')"
count=0
for tag in $tags; do
    version="${tag#v}"
    dpkg --compare-versions "$version" ge "$FIRST" || continue
    deb="fabricctl_${version}_all.deb"
    if ! gh release download "$tag" --repo "$GITHUB_REPOSITORY" --pattern "$deb" --dir "$TO" || [ ! -f "$TO/$deb" ]; then
        echo "error: release $tag has no $deb: nothing is published without it (hosts may be pinned to it)" >&2
        exit 1
    fi
    found="$(dpkg-deb -f "$TO/$deb" Version)"
    if [ "$found" != "$version" ]; then
        echo "error: release $tag: $deb holds version $found" >&2
        exit 1
    fi
    count=$((count + 1))
done
if [ "$count" -eq 0 ]; then
    echo "error: no full release from $FIRST found in $GITHUB_REPOSITORY" >&2
    exit 1
fi
echo "$count releases:"
ls "$TO"
