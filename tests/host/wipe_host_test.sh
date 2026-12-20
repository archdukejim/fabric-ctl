#!/bin/bash
# -----------------------------------------------------------------------
# tests/host/wipe_host.sh without a host: its commands run here, /opt and /etc turned into a scratch folder's, against
# stand-ins for apt-get, dpkg-query, docker and the install's own uninstall. Then upgrade.sh itself: with a host whose
# wipe is not confirmed it stops before it installs anything. What a real host does is proven only by the host tests.
# Pure, in the consent suite.
#   bash tests/host/wipe_host_test.sh
# -----------------------------------------------------------------------
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
PASS=0; FAIL=0
check() { if (set +o pipefail; eval "$2"); then echo "PASS $1"; PASS=$((PASS+1)); else echo "FAIL $1"; FAIL=$((FAIL+1)); fi; }
T=$(mktemp -d) || exit 1
trap 'rm -rf "${T:?}"' EXIT
export T
mkdir "$T/bin"
# the package: there while $T/package is
printf '#!/bin/bash\n[ -e "$T/package" ]\n' > "$T/bin/dpkg-query"
cat > "$T/bin/apt-get" <<'SH'
#!/bin/bash
echo "apt-get $*" >> "$T/log"
[ "$(cat "$T/apt.rc")" = 0 ] && rm -f "${T:?}/package"
SH
cat > "$T/bin/docker" <<'SH'
#!/bin/bash
[ -e "$T/docker-down" ] && exit 1
cat "$T/containers"
SH
chmod +x "$T/bin/"*
export PATH="$T/bin:$PATH"
install() {   # a fabric install; its uninstall works, or refuses: ok | refuses
    mkdir -p "$T/opt/fabric/lib/fabriclib" "$T/etc/fabric/openbao" "$T/etc/systemd/system" "$T/etc/apt/sources.list.d"
    touch "$T/etc/systemd/system/fabric.target" "$T/etc/apt/sources.list.d/fabric.list"
    printf 'my-app\nnginx\nsamba\n' > "$T/containers"
    cat > "$T/opt/fabric/lib/fabriclib/cli.py" <<PY
import os, shutil, sys
t = os.environ["T"]
open(t + "/log", "a").write("cli " + " ".join(sys.argv[1:]) + "\n")
if "$1" != "ok":
    sys.exit("error: refused")
shutil.rmtree(t + "/opt/fabric"); shutil.rmtree(t + "/etc/fabric"); os.remove(t + "/etc/systemd/system/fabric.target")
open(t + "/containers", "w").write("my-app\n")
PY
}
host() {   # a clean host: no package, no fabric, another container running
    rm -rf "${T:?}/opt" "${T:?}/etc" "${T:?}/package" "${T:?}/docker-down"; : > "$T/log"; echo 0 > "$T/apt.rc"
    printf 'my-app\n' > "$T/containers"
}
wipe() {   # -> output, then the exit code on the last line
    (R() { local cmd="${1//\/opt\//$T/opt/}"; bash -c "${cmd//\/etc\//$T/etc/}"; }
     # shellcheck source=tests/host/wipe_host.sh
     . "$HERE/wipe_host.sh"; wipe_host; echo "exit=$?")
}

host; out=$(wipe)
check "a host without fabric: nothing to remove, wiped" "grep -q 'exit=0' <<<\"\$out\" && [ ! -s '$T/log' ]"
host; install ok; touch "$T/package"; out=$(wipe)
check "fabric and its package: uninstalled by its own command, then the package purged" \
    "grep -q 'exit=0' <<<\"\$out\" && head -1 '$T/log' | grep -qx 'cli uninstall --yes --no-export' && \
     tail -1 '$T/log' | grep -qx 'apt-get purge -y -q fabricctl'"
check "…another container and nothing of fabric's apt source left" \
    "grep -qx my-app '$T/containers' && [ ! -e '$T/etc/apt/sources.list.d/fabric.list' ]"
host; install ok; out=$(wipe)
check "fabric running with its package already gone (an apt purge since 0.10.1) is removed too" \
    "grep -q 'exit=0' <<<\"\$out\" && grep -q '^cli uninstall' '$T/log' && ! grep -q apt-get '$T/log'"
host; touch "$T/package"; out=$(wipe)
check "the package alone, never set up, is purged" "grep -q 'exit=0' <<<\"\$out\" && grep -q 'apt-get purge' '$T/log'"
host; install refuses; touch "$T/package"; out=$(wipe)
check "negative: an uninstall that refuses: not wiped, naming what is left" \
    "grep -q 'exit=1' <<<\"\$out\" && grep -q 'still there:.*/opt/fabric.*container samba, container nginx' <<<\"\$out\""
host; touch "$T/package"; echo 1 > "$T/apt.rc"; out=$(wipe)
check "negative: a package that does not go: not wiped" \
    "grep -q 'exit=1' <<<\"\$out\" && grep -q 'still there: the package' <<<\"\$out\""
host; touch "$T/docker-down"; out=$(wipe)
check "negative: a Docker that does not answer is not taken for no containers" \
    "grep -q 'exit=1' <<<\"\$out\" && grep -q 'docker does not answer' <<<\"\$out\""

# a host that takes every command and answers none (apt's two services apart): the wipe is not confirmed
cat > "$T/bin/ssh" <<'SH'
#!/bin/bash
cmd="${*: -1}"; printf '%s\n' "$cmd" >> "$T/ssh.log"
exit 0
SH
printf '#!/bin/bash\nexit 0\n' > "$T/bin/scp"; chmod +x "$T/bin/ssh" "$T/bin/scp"; : > "$T/ssh.log"
out=$(env TARGET=nobody@wipe-test.invalid HOST_IP=192.0.2.1 LAN_CIDR=192.0.2.0/24 GATEWAY=192.0.2.254 KEY=/nonexistent \
    FROM=0.8.0 TO_SUITE=testing FABRIC_TEST_OUT="$T/out" timeout 60 bash "$HERE/upgrade.sh" 2>&1; echo "exit=$?")
check "upgrade.sh stops when the host does not say it is wiped, before it installs the old release" \
    "grep -q 'exit=1' <<<\"\$out\" && grep -q 'FAIL the host starts without fabric' <<<\"\$out\" && \
     grep -q uninstall '$T/ssh.log' && ! grep -qE 'wget|apt-get.*install|setup' '$T/ssh.log'"
echo; echo "$PASS passed, $FAIL failed"
exit $FAIL
