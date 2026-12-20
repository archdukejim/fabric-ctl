#!/bin/bash
# -----------------------------------------------------------------------
# Build fabric's signed apt repository (manual 1.3.1.2, 2.1.1.2, 2.1.3.7): suite
# `stable` lists every released package given, suite `testing` a release
# candidate's, signed with the repository key. The indexes are written with
# apt-ftparchive (apt-utils): Ubuntu's reprepro keeps one version per suite.
# <out> gets only what is published: dists/, pool/<suite>/, public.key and
# index.html. A suite's names come from packaging/apt/distributions.
#
#   GPG_PRIVATE_KEY=<armored key> GPG_PASSPHRASE=<its passphrase> \
#     packaging/apt/build-repo.sh <out> <stable-debs-dir> [<testing-debs-dir>]
#
# The key comes from the environment (Actions secrets), never a command line.
# -----------------------------------------------------------------------
set -euo pipefail
OUT="${1:?usage: build-repo.sh <out> <stable-debs-dir> [<testing-debs-dir>]}"
STABLE="${2:?the folder of the released .deb files}"
TESTING="${3:-}"
: "${GPG_PRIVATE_KEY:?the signing key of the repository, armored}"
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# the key in a throwaway keyring; its passphrase given to gpg-agent once, so gpg signs without asking
export GNUPGHOME="$WORK/gnupg"
mkdir -m 0700 "$GNUPGHOME"
echo "allow-preset-passphrase" > "$GNUPGHOME/gpg-agent.conf"
printf '%s\n' "$GPG_PRIVATE_KEY" | gpg --batch --quiet --import
if [ -n "${GPG_PASSPHRASE:-}" ]; then
    for grip in $(gpg --batch --with-colons --with-keygrip --list-secret-keys | awk -F: '$1 == "grp" {print $10}'); do
        printf '%s' "$GPG_PASSPHRASE" | /usr/lib/gnupg/gpg-preset-passphrase --preset "$grip"
    done
fi

# Purpose: one field of a suite's entry in packaging/apt/distributions.
# Inputs:  $1 — the suite; $2 — the field's name.
# Returns: its value on stdout.
# Fails:   1 when the suite or the field is not there.
# Feeds:   build_suite.
suite_field() {
    awk -v suite="$1" -v field="$2" 'BEGIN {RS = ""; FS = "\n"}
        $0 ~ "(^|\n)Suite: " suite "(\n|$)" {
            for (i = 1; i <= NF; i++) if (index($i, field ": ") == 1) {print substr($i, length(field) + 3); found = 1}}
        END {exit !found}' "$HERE/distributions"
}

# Purpose: one suite: its packages in pool/<suite>/, its Packages for each architecture, its signed Release.
# Inputs:  $1 — the suite; $2 — the folder of its .deb files ("" or an empty folder: a suite with no package, which
#          still gets signed indexes).
# Returns: 0; written under $WORK/repo.
# Fails:   stops the script on a file that is not a fabricctl package, two packages of one version, a missing field,
#          or a failed signature.
# Feeds:   the repository below.
build_suite() {
    local suite="$1" from="$2" dist="$WORK/repo/dists/$1" deb arch field value versions="" options=()
    mkdir -p "$WORK/repo/pool/$suite" "$dist"
    if [ -n "$from" ]; then
        for deb in "$from"/*.deb; do
            [ "$(dpkg-deb -f "$deb" Package)" = fabricctl ] || { echo "error: $deb is not a fabricctl package" >&2; exit 1; }
            versions+="$(dpkg-deb -f "$deb" Version)"$'\n'
            cp "$deb" "$WORK/repo/pool/$suite/"
        done
    fi
    if [ -n "$(printf '%s' "$versions" | sort | uniq -d)" ]; then
        echo "error: suite $suite was given two packages of one version" >&2; exit 1
    fi
    for field in Origin Label Suite Codename Architectures Components Description; do
        value="$(suite_field "$suite" "$field")" || { echo "error: no $field for suite $suite" >&2; exit 1; }
        options+=(-o "APT::FTPArchive::Release::$field=$value")
    done
    for arch in $(suite_field "$suite" Architectures); do
        mkdir -p "$dist/main/binary-$arch"
        # from the repository's root, so each Filename is relative to it
        (cd "$WORK/repo" && apt-ftparchive --arch "$arch" packages "pool/$suite") > "$dist/main/binary-$arch/Packages"
        gzip -9nk "$dist/main/binary-$arch/Packages"
    done
    # written outside the suite's folder first: the Release lists every file in it
    apt-ftparchive "${options[@]}" release "$dist" > "$WORK/Release"
    mv "$WORK/Release" "$dist/Release"
    gpg --batch --quiet --digest-algo SHA512 --clearsign --output "$dist/InRelease" "$dist/Release"
    gpg --batch --quiet --digest-algo SHA512 --armor --detach-sign --output "$dist/Release.gpg" "$dist/Release"
}

shopt -s nullglob
build_suite stable "$STABLE"
build_suite testing "$TESTING"

rm -rf "${OUT:?}"
mkdir -p "$OUT"
cp -a "$WORK/repo/dists" "$WORK/repo/pool" "$OUT/"
gpg --batch --armor --export > "$OUT/public.key"
touch "$OUT/.nojekyll"                    # GitHub Pages serves the tree as it is
# the site's own page: how to add the repository, and the key's fingerprint to check it against
FPR="$(gpg --batch --with-colons --list-keys | awk -F: '$1 == "fpr" {print $10; exit}')"
URL="${APT_URL:-https://archdukejim.github.io/fabric-ctl}"
cat > "$OUT/index.html" <<EOF
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>fabric apt repository</title>
<style>body{font-family:system-ui,sans-serif;max-width:52rem;margin:2rem auto;padding:0 1rem;line-height:1.5}
pre{background:#f4f4f4;padding:.8rem;overflow-x:auto}code{font-size:.9rem}</style></head>
<body>
<h1>fabric apt repository</h1>
<p>Signed packages of <code>fabricctl</code>, for Ubuntu 22.04, 24.04 and 26.04 (amd64 and arm64). Suite <code>stable</code>
holds every release from 0.8.0 (<code>apt list -a fabricctl</code>); <code>testing</code> a release candidate.</p>
<pre><code>wget -qO- $URL/public.key | sudo gpg --dearmor -o /usr/share/keyrings/fabric-archive-keyring.gpg
echo "deb [signed-by=/usr/share/keyrings/fabric-archive-keyring.gpg] $URL stable main" | sudo tee /etc/apt/sources.list.d/fabric.list
sudo apt update &amp;&amp; sudo apt install fabricctl
sudo fabricctl setup</code></pre>
<p>Signing key fingerprint: <code>$FPR</code></p>
<p>Source and manual: <a href="https://github.com/archdukejim/fabric-ctl">github.com/archdukejim/fabric-ctl</a></p>
</body></html>
EOF
echo "$OUT"
