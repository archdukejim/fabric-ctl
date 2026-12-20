#!/bin/bash
# -----------------------------------------------------------------------
# apt takes the fabricctl package on each supported Ubuntu (22.04, 24.04, 26.04), in clean containers against Ubuntu's own
# archive: on a machine that is up to date, and on one whose updates wait. With an update of systemd-timesyncd waiting,
# 24.04's apt refused every release up to 0.10.3 (2.3.1.NEW-lab-tests-0104.1). What apt would do is asked (`-s`); a whole
# install is the host tests' and the sandbox's.
#
#   bash tests/release/install_deb_test.sh <fabricctl_….deb>          needs docker and the internet
# -----------------------------------------------------------------------
set -uo pipefail
DEB="${1:?the package to install}"
[ -f "$DEB" ] || { echo "no package at $DEB" >&2; exit 2; }
PASS=0; FAIL=0
check() { if (set +o pipefail; eval "$2"); then echo "PASS $1"; PASS=$((PASS+1)); else echo "FAIL $1"; FAIL=$((FAIL+1)); fi; }
W="$(mktemp -d)" || exit 1
trap 'rm -rf "${W:?}"' EXIT
chmod 0755 "$W"; cp "$DEB" "$W/fabricctl.deb"; chmod 0644 "$W/fabricctl.deb"
cat > "$W/client.sh" <<'SH'
set -eu
export DEBIAN_FRONTEND=noninteractive LC_ALL=C
. /etc/os-release
url=$(grep -rhoE 'https?://[a-z.]*(archive|ports)\.ubuntu\.com/[a-z-]*' /etc/apt/ | head -1)
from() { for pocket in "$@"; do echo "deb $url $pocket main universe"; done > /etc/apt/sources.list; apt-get update -qq; }
rm -f /etc/apt/sources.list.d/*
ask() { apt-get install -s /w/fabricctl.deb > /tmp/out 2>&1 && echo "$1: taken" || { echo "$1: refused"; tail -5 /tmp/out; }
        grep '^Remv' /tmp/out | sed "s/^/$1: /" || true; }
# the machine as Ubuntu's first image of this version had it, then told of the updates since
apt-mark hold libsystemd0 libudev1 > /dev/null
from "$VERSION_CODENAME"
apt-mark unhold libsystemd0 libudev1 > /dev/null
apt-get install -y -qq --allow-downgrades --no-install-recommends systemd systemd-timesyncd \
    "libsystemd0=$(apt-cache madison systemd | awk 'NR==1{print $3}')" "libudev1=$(apt-cache madison systemd | awk 'NR==1{print $3}')" > /tmp/setup 2>&1 \
    || { tail -5 /tmp/setup; exit 1; }
from "$VERSION_CODENAME" "$VERSION_CODENAME-updates" "$VERSION_CODENAME-security"
echo "waiting: $(apt list --upgradable 2>/dev/null | grep -c '^systemd-timesyncd/')"
ask waiting
apt-get upgrade -y -qq > /tmp/setup 2>&1 || { tail -5 /tmp/setup; exit 1; }
ask current
SH
for version in 22.04 24.04 26.04; do
    docker run --rm -v "$W:/w:ro" "ubuntu:$version" bash /w/client.sh > "$W/$version.log" 2>&1 || echo "the container failed" >> "$W/$version.log"
    check "Ubuntu $version, its updates waiting ($(grep '^waiting: [0-9]' "$W/$version.log")): apt takes the package" "grep -qx 'waiting: taken' '$W/$version.log'"
    check "Ubuntu $version, up to date: apt takes the package" "grep -qx 'current: taken' '$W/$version.log'"
    check "Ubuntu $version: the only package apt removes is the clock service chrony replaces" \
        "! grep 'Remv' '$W/$version.log' | grep -qv 'Remv systemd-timesyncd ' && ! grep -q 'the container failed' '$W/$version.log'"
    [ "$FAIL" = 0 ] || sed 's/^/    /' "$W/$version.log"
done
echo; echo "$PASS passed, $FAIL failed"
exit $((FAIL > 0))
