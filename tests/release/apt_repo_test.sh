#!/bin/bash
# -----------------------------------------------------------------------
# The apt repository a host uses (manual 1.3.1.2, decision 2.1.3.7), built by packaging/apt/build-repo.sh from small
# packages and a throwaway key, then used by apt itself in clean Ubuntu 22.04, 24.04 and 26.04 containers with no
# network (apt_repo_client.sh). Also what stops a publish: packaging/apt/fetch-releases.sh with a release whose package
# is missing (`gh`, an external service, is stood in for by a script over a folder).
#
#   bash tests/release/apt_repo_test.sh          needs docker, gpg, dpkg-deb, apt-ftparchive
# -----------------------------------------------------------------------
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
PASS=0; FAIL=0
check() { if (set +o pipefail; eval "$2"); then echo "PASS $1"; PASS=$((PASS+1)); else echo "FAIL $1"; FAIL=$((FAIL+1)); fi; }
W="$(mktemp -d)"
trap 'rm -rf "${W:?}"' EXIT
chmod 0755 "$W"                 # apt reads the repository as its own user, _apt

# a small package: $1 version, $2 folder
package() {
    local tree="$W/tree"
    rm -rf "${tree:?}"; mkdir -p "$tree/DEBIAN" "$2"
    printf 'Package: fabricctl\nVersion: %s\nArchitecture: all\nMaintainer: test <test@test.invalid>\nDescription: test\n' \
        "$1" > "$tree/DEBIAN/control"
    dpkg-deb --build --root-owner-group "$tree" "$2/fabricctl_$1_all.deb" >/dev/null
}
# a throwaway signing key with a passphrase, as the repository's has: $1 name; its armored secret key in $W/$1.key
key() {
    mkdir -m 0700 "$W/gnupg-$1"
    echo "passphrase-$1" > "$W/$1.pass"
    GNUPGHOME="$W/gnupg-$1" gpg --batch --quiet --pinentry-mode loopback --passphrase-file "$W/$1.pass" \
        --quick-gen-key "$1 <$1@test.invalid>" rsa3072 sign 1d 2>/dev/null
    GNUPGHOME="$W/gnupg-$1" gpg --batch --quiet --pinentry-mode loopback --passphrase-file "$W/$1.pass" --armor \
        --export-secret-keys > "$W/$1.key"
    GNUPGHOME="$W/gnupg-$1" gpgconf --kill gpg-agent
}
# the repository built with key $1 into $2, from the folders $3 (stable) and $4 (testing)
build() {
    GPG_PRIVATE_KEY="$(cat "$W/$1.key")" GPG_PASSPHRASE="$(cat "$W/$1.pass")" \
        bash "$REPO/packaging/apt/build-repo.sh" "$2" "$3" "${4:-}"
}

VERSIONS="0.8.0 0.9.5 0.10.0 0.10.4"         # 0.10 is newer than 0.9: by version, never by text
for v in $VERSIONS; do package "$v" "$W/stable"; done
package "0.10.5~git20261219.abc" "$W/testing"
key repo; key other
check "the repository is built" "build repo '$W/site' '$W/stable' '$W/testing' > '$W/build.log' 2>&1 || { cat '$W/build.log'; false; }"
check "only what is published is written: the suites, the pool, the key and the page" \
    "[ \"\$(ls -A '$W/site' | LC_ALL=C sort | tr '\n' ' ')\" = '.nojekyll dists index.html pool public.key ' ]"
check "the suites keep the names hosts accepted: Origin, Label, Suite, Codename, both architectures" \
    "for s in stable testing; do for l in 'Origin: open-fabric' 'Label: fabric' \"Suite: \$s\" \"Codename: \$s\" \
     'Architectures: amd64 arm64' 'Components: main'; do grep -qx \"\$l\" '$W/site/dists/'\$s/Release || exit 1; done; done"
check "each architecture's index lists every release" \
    "for a in amd64 arm64; do [ \"\$(grep -c '^Version: ' '$W/site/dists/stable/main/binary-'\$a/Packages)\" = 4 ] || exit 1; done"
check "stable's index never names the candidate, nor testing's a release" \
    "! grep -rq '0.10.5' '$W/site/dists/stable' && ! grep -q '^Version: 0.10.4' '$W/site/dists/testing/main/binary-amd64/Packages'"
check "no secret key is in what is published" "! grep -rq 'PRIVATE KEY' '$W/site'"
check "with no candidate, testing is empty and still signed" \
    "build repo '$W/site-empty' '$W/stable' > /dev/null 2>&1 && [ ! -s '$W/site-empty/dists/testing/main/binary-amd64/Packages' ] \
     && [ -s '$W/site-empty/dists/testing/InRelease' ]"

# refused: what must not be published
mkdir "$W/twice" "$W/foreign"
cp "$W/stable/fabricctl_0.9.5_all.deb" "$W/twice/a_all.deb"; cp "$W/stable/fabricctl_0.9.5_all.deb" "$W/twice/b_all.deb"
echo "not a package" > "$W/foreign/fabricctl_1.0.0_all.deb"
check "refused: two packages of one version, with nothing written" \
    "! build repo '$W/no1' '$W/twice' > '$W/no1.log' 2>&1 && grep -q 'two packages of one version' '$W/no1.log' && [ ! -e '$W/no1' ]"
check "refused: a file that is not a package, with nothing written" \
    "! build repo '$W/no2' '$W/foreign' > '$W/no2.log' 2>&1 && grep -q 'is not a fabricctl package' '$W/no2.log' && [ ! -e '$W/no2' ]"

# the releases it is built from: `gh` answers from a folder of releases
mkdir "$W/bin"
cat > "$W/bin/gh" <<'GH'
#!/bin/bash
# gh release list …: the full releases; gh release download <tag> … --pattern <file> --dir <folder>
if [ "$2" = list ]; then ls "$RELEASES"; exit; fi
tag="$3"; while [ $# -gt 0 ]; do case "$1" in --pattern) f="$2" ;; --dir) d="$2" ;; esac; shift; done
cp "$RELEASES/$tag/$f" "$d/" 2>/dev/null || { echo "no assets match the file pattern" >&2; exit 1; }
GH
chmod 0755 "$W/bin/gh"
for v in 0.7.2 $VERSIONS; do mkdir -p "$W/releases/v$v"; done
for v in $VERSIONS; do cp "$W/stable/fabricctl_${v}_all.deb" "$W/releases/v$v/"; done
fetch() { PATH="$W/bin:$PATH" RELEASES="$W/releases" GITHUB_REPOSITORY=test/test bash "$REPO/packaging/apt/fetch-releases.sh" "$1"; }
check "every full release from 0.8.0 is fetched, an older one left out (it has no package here, and none is asked for)" \
    "fetch '$W/got' > /dev/null 2>&1 && diff -r '$W/got' '$W/stable'"
rm "$W/releases/v0.9.5/fabricctl_0.9.5_all.deb"
check "refused: a release with no package stops the publish, naming it" \
    "! fetch '$W/gap' > '$W/gap.log' 2>&1 && grep -q 'release v0.9.5 has no fabricctl_0.9.5_all.deb' '$W/gap.log'"
cp "$W/stable/fabricctl_0.10.0_all.deb" "$W/releases/v0.9.5/fabricctl_0.9.5_all.deb"
check "refused: a package of another version" \
    "! fetch '$W/wrong' > '$W/wrong.log' 2>&1 && grep -q 'holds version 0.10.0' '$W/wrong.log'"

# as a host: the same steps in each supported Ubuntu
gpg --dearmor < "$W/site/public.key" > "$W/repo.gpg"
build other "$W/site-other" "$W/stable" > /dev/null 2>&1
cp -a "$W/site" "$W/site-changed"
sed -i 's/^Version: 0.9.5$/Version: 99.0/' "$W"/site-changed/dists/stable/main/binary-*/Packages
for p in "$W"/site-changed/dists/stable/main/binary-*/Packages; do gzip -9nkf "$p"; done
chmod -R a+rX "$W/site" "$W/site-other" "$W/site-changed" "$W/repo.gpg"
for ubuntu in 22.04 24.04 26.04; do
    out="$(docker run --rm --network none -v "$W/site:/site:ro" -v "$W/site-other:/site-other:ro" \
           -v "$W/site-changed:/site-changed:ro" -v "$W/repo.gpg:/repo.gpg:ro" \
           -v "$HERE/apt_repo_client.sh:/client.sh:ro" "ubuntu:$ubuntu" bash /client.sh 2>&1)"
    echo "$out" | sed "s/^\(PASS\|FAIL\) /\1 $ubuntu: /"
    PASS=$((PASS + $(grep -c '^PASS ' <<< "$out"))); FAIL=$((FAIL + $(grep -c '^FAIL ' <<< "$out")))
    check "$ubuntu: the client's checks ran to their end" "grep -qx 'client done' <<< \"\$out\""
done
echo
echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
