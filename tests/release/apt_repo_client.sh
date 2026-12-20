#!/bin/bash
# The host's side of apt_repo_test.sh, inside a clean Ubuntu container with no network: the repository at /site, the same
# signed by another key at /site-other, one with a changed index at /site-changed, its key at /repo.gpg.
set -uo pipefail
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
check() { if (set +o pipefail; eval "$2"); then echo "PASS $1"; else echo "FAIL $1"; fi; }
SOURCE=/etc/apt/sources.list.d/fabric.list
PIN=/etc/apt/preferences.d/fabricctl
rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*          # only fabric's repository
source_is() { echo "deb [signed-by=/repo.gpg] file:$1 $2 main" > "$SOURCE"; rm -rf /var/lib/apt/lists/*; }
pin() { printf 'Package: fabricctl\nPin: version %s\nPin-Priority: 999\n' "$1" > "$PIN"; }
installed() { dpkg-query -W -f '${Version}' fabricctl 2>/dev/null; }
install() { apt-get install -y -qq "$@" > /tmp/install.log 2>&1; }
remove() { apt-get purge -y -qq fabricctl > /dev/null 2>&1; }
upgrade() { apt-get update -qq > /dev/null 2>&1; apt-get upgrade -y -qq > /tmp/upgrade.log 2>&1; }

source_is /site stable
check "apt update accepts the repository, with no warning" \
    "apt-get update > /tmp/update.log 2>&1 && ! grep -E '^(W|E):' /tmp/update.log"
check "every release is listed, and never the candidate" \
    "[ \"\$(apt-cache madison fabricctl | awk '{print \$3}' | tr '\n' ' ')\" = '0.10.4 0.10.0 0.9.5 0.8.0 ' ]"
check "an older release installs by its number" "install fabricctl=0.9.5 && [ \"\$(installed)\" = 0.9.5 ]"
check "negative: a version that is no release is refused" "! install fabricctl=0.9.9 && [ \"\$(installed)\" = 0.9.5 ]"
check "with no pin, an upgrade gets the newest" "upgrade; [ \"\$(installed)\" = 0.10.4 ]"
remove
check "with no pin, a new install gets the newest" "install fabricctl && [ \"\$(installed)\" = 0.10.4 ]"
pin 0.9.5
check "a pin older than what is installed changes nothing" \
    "upgrade; install fabricctl; [ \"\$(installed)\" = 0.10.4 ]"
remove
check "a pin written before the install decides it" "install fabricctl && [ \"\$(installed)\" = 0.9.5 ]"
check "...and holds through apt upgrade" "upgrade; [ \"\$(installed)\" = 0.9.5 ]"
pin 0.10.0
check "the pin raised: apt install moves to that release, not the newest" "install fabricctl && [ \"\$(installed)\" = 0.10.0 ]"
remove; rm -f "$PIN"
source_is /site testing
check "the testing suite offers the candidate alone" "apt-get update -qq && \
    [ \"\$(apt-cache madison fabricctl | awk '{print \$3}')\" = '0.10.5~git20261219.abc' ]"
for bad in "/site-other:another key's signature" "/site-changed:a changed index"; do
    source_is "${bad%%:*}" stable
    check "refused: ${bad#*:}; nothing is offered from it" "apt-get update > /tmp/bad.log 2>&1; \
        grep -qE '^(W|E):' /tmp/bad.log && [ -z \"\$(apt-cache madison fabricctl 2>/dev/null)\" ] && ! install fabricctl"
done
echo "client done"
