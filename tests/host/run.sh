#!/bin/bash
# -----------------------------------------------------------------------
# End-to-end test on a REAL host (e.g. a Raspberry Pi) over SSH, from the
# package, as users install it:
#   wait for the host's own apt upgrades (wait_for_apt.sh)
#   -> apt install ./fabricctl_<v>_all.deb -> fabricctl setup --file vars.yaml
#   -> doctor, fabric.target, info.<domain>/certs/ (HTTP + HTTPS), RFC2136 with an
#   embedded TSIG key, restricted sign-in (real Keycloak), re-run, stop/start.
#
#   TARGET=tempuser@192.168.4.57 HOST_IP=192.168.4.57 LAN_CIDR=192.168.4.0/22 \
#   GATEWAY=192.168.4.1 [DOMAIN=pitest.home.arpa] [KEY=~/.ssh/id] [EXTRA_VARS=$'site_name: lan\nldap_base_dn: dc=lan'] \
#   [APT_SUITE=stable|testing] [WIPE=1] tests/host/run.sh
#   (WIPE=1: a host that already holds a fabric install is wiped first, with no backup; without it, refused)
#   (APT_SUITE: install from fabric's signed apt repository, as users do, instead of a .deb built here)
#
# It INSTALLS fabric on that host (Docker, firewall, services): use a
# disposable machine. The install is left in place; CLEANUP=1 uninstalls it.
# The SSH user needs key login and passwordless sudo.
# -----------------------------------------------------------------------
set -uo pipefail
: "${TARGET:?user@host}" "${HOST_IP:?}" "${LAN_CIDR:?}" "${GATEWAY:?}"
DOMAIN="${DOMAIN:-pitest.home.arpa}"
KEY="${KEY:-$HOME/.ssh/fabric-test_ed25519}"
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="${FABRIC_TEST_OUT:-/tmp/fabric-tests}/host"
SSH=(ssh -o BatchMode=yes -o ServerAliveInterval=30 -i "$KEY" "$TARGET")
PASS=0; FAIL=0
check() { if (set +o pipefail; eval "$2"); then echo "PASS $1"; PASS=$((PASS+1)); else echo "FAIL $1"; FAIL=$((FAIL+1)); fi; }
R() { "${SSH[@]}" "sudo bash -lc $(printf '%q' "$*")"; }          # run as root on the host
put() { scp -q -o BatchMode=yes -i "$KEY" "$1" "$TARGET:/tmp/$(basename "$1")"; }
# shellcheck source=tests/host/wait_for_apt.sh
. "$REPO/tests/host/wait_for_apt.sh"
rm -rf "$OUT"; mkdir -p "$OUT"

LOGIN=$("${SSH[@]}" whoami); HOSTNAME_=$("${SSH[@]}" 'hostname -s')
echo "--- target: $TARGET ($("${SSH[@]}" 'uname -m; . /etc/os-release; echo $PRETTY_NAME' | tr '\n' ' '))"

wait_for_apt || { echo "FAIL the host's own apt upgrades finish before the test; nothing was installed"; exit 1; }

# An install already on the host makes every result after it mean nothing: setup runs over it (2.3.1.63). Refused,
# naming what is there; WIPE=1 removes fabric and its data first, with no backup, as upgrade.sh does.
if "${SSH[@]}" 'test -e /opt/fabric || test -e /etc/systemd/system/fabric.target'; then
    if [ "${WIPE:-}" != 1 ]; then
        echo "FAIL the host already holds a fabric install (/opt/fabric or fabric.target): nothing was installed."
        echo "     Run again with WIPE=1 to remove fabric and its data first (no backup), or wipe the host yourself."
        exit 1
    fi
    # shellcheck source=tests/host/wipe_host.sh
    . "$REPO/tests/host/wipe_host.sh"
    echo "--- wipe: fabric and its data, with no backup (WIPE=1)"
    wipe_host > "$OUT/wipe.log" 2>&1
    check "the host starts without fabric" "tail -n 1 '$OUT/wipe.log' | grep -qx 'wiped: nothing of fabric is left'"
    if [ "$FAIL" != 0 ]; then
        echo "nothing was installed: $(tail -n 1 "$OUT/wipe.log")   (log: $OUT/wipe.log)"; exit 1
    fi
fi

if [ -n "${APT_SUITE:-}" ]; then
    # as users install it (manual 3.3.1): fabric's signed apt repository on GitHub Pages, suite stable or testing
    APT_URL="${APT_URL:-https://archdukejim.github.io/fabric-ctl}"
    R "wget -qO- $APT_URL/public.key | gpg --dearmor --yes -o /usr/share/keyrings/fabric-archive-keyring.gpg &&        echo 'deb [signed-by=/usr/share/keyrings/fabric-archive-keyring.gpg] $APT_URL $APT_SUITE main'        > /etc/apt/sources.list.d/fabric.list && apt-get update &&        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq fabricctl" > "$OUT/apt.log" 2>&1
    check "fabric's apt repository ($APT_SUITE) is trusted by its key and installs fabricctl"         "R 'dpkg -s fabricctl' | grep -q '^Status: install ok installed' && ! grep -qiE 'NO_PUBKEY|not signed|GPG error' '$OUT/apt.log'"
else
    DEB=$(OUT="$OUT/dist" bash "$REPO/packaging/deb/build-deb.sh") || { echo "FAIL package build"; exit 1; }
    put "$DEB"
    R "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq /tmp/$(basename "$DEB")" > "$OUT/apt.log" 2>&1
    check "package installs with apt on the host" "R 'dpkg -s fabricctl' | grep -q '^Status: install ok installed'"
fi

TSIG_SECRET=$(openssl rand -base64 32)
cat > "$OUT/vars.yaml" <<EOF
domain: $DOMAIN
hostname: $HOSTNAME_
host_ip: $HOST_IP
lan_cidr: $LAN_CIDR
lan_gateway: $GATEWAY
friendly_name: Fabric host test
ad_domain: ad.$DOMAIN
ad_password_policy: {minimum_length: 14, complexity: true, history: 24, minimum_age_days: 0, maximum_age_days: 0, lockout_threshold: 10, lockout_minutes: 15, lockout_window_minutes: 15}
install_keycloak: true
install_webui: true
# the first Directory Administrator (2.1.6.69): their own name, never fabric-admin; required by --non-interactive
webui_admin_user: host.admin
webui_admin_first_name: Host
webui_admin_last_name: Test
tsig_keys:
- { name: npm, records: [npm], secret: "$TSIG_SECRET", acls: [npm-updaters] }
EOF
# EXTRA_VARS: more settings for a fresh install, one YAML line each (e.g. "site_name: lan" for a federation root)
[ -n "${EXTRA_VARS:-}" ] && printf '%s\n' "$EXTRA_VARS" >> "$OUT/vars.yaml"
put "$OUT/vars.yaml"

echo "--- setup (this host builds its images; takes a while on a Pi)"
start=$(date +%s)
# the first admin's password for a fresh install, in a 0600 file (2.1.6.33: never on a command line); a re-run on an
# install that has its admin ignores it
ADMIN_PW="Fx9-$(openssl rand -hex 12)"
( umask 077; printf '%s\n' "$ADMIN_PW" > "$OUT/admin-pw" )
scp -q -p -o BatchMode=yes -i "$KEY" "$OUT/admin-pw" "$TARGET:/tmp/admin-pw"
# Decision 2.1.2.28: setup's unit restarted while it works, as a fresh Ubuntu's unattended-upgrades does (2.3.1.55,
# 2.3.1.57). Once deploy is done the password file is deleted, so the password is only in the hand-off, as when it is
# typed; then a program the worker runs on is replaced and needrestart runs in its automatic mode (it must leave the
# unit alone), systemd re-executes (the unit runs on), and the unit is restarted (the worker carries on).
restart_cases() {
    local t=0 pid id1
    until R "grep -qx -- '- deploy' /opt/fabric/config/setup-run.yaml 2>/dev/null && systemctl is-active -q fabric-setup.service"; do
        sleep 5; t=$((t + 5)); [ "$t" -ge 1800 ] && { echo "reached=no"; return; }
    done
    echo "reached=yes"
    R "rm -f /tmp/admin-pw"
    pid=$(R "systemctl show -p MainPID --value fabric-setup.service")
    id1=$(R "systemctl show -p InvocationID --value fabric-setup.service")
    R "pkg=\$(dpkg -S \"\$(readlink -f /proc/$pid/exe)\" | cut -d: -f1); echo package=\$pkg; DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1 apt-get -o DPkg::Lock::Timeout=600 install --reinstall -y -qq \$pkg >/dev/null 2>&1"
    if R "ls -l /proc/$pid/exe" | grep -q deleted; then echo "outdated=yes"; else echo "outdated=no"; fi
    R "NEEDRESTART_MODE=a needrestart -r a 2>&1 | tail -5"
    sleep 5
    if [ "$(R "systemctl show -p InvocationID --value fabric-setup.service")" = "$id1" ]; then echo "needrestart_left_it=yes"; else echo "needrestart_left_it=no"; fi
    R "systemctl daemon-reexec"; sleep 5
    if [ "$(R "systemctl show -p InvocationID --value fabric-setup.service")" = "$id1" ]; then echo "reexec_left_it=yes"; else echo "reexec_left_it=no"; fi
    R "systemctl restart fabric-setup.service"; sleep 5
    if R "systemctl is-active -q fabric-setup.service" && [ "$(R "systemctl show -p InvocationID --value fabric-setup.service")" != "$id1" ]; then
        echo "restarted=yes"; else echo "restarted=no"; fi
}
restart_cases > "$OUT/restart.txt" 2>&1 &
WATCH=$!
R "fabricctl setup --file /tmp/vars.yaml --non-interactive --yes --approve all --admin-password-file /tmp/admin-pw" \
    > "$OUT/setup.log" 2>&1
wait "$WATCH"
R "rm -f /tmp/admin-pw"
echo "    setup took $(( ($(date +%s) - start) / 60 )) min"
check "setup completes" "grep -q 'fabric is ready' '$OUT/setup.log'"
check "2.1.2.28: a program the worker runs on replaced mid-install: needrestart in automatic mode leaves its unit alone" \
    "grep -qx reached=yes '$OUT/restart.txt' && grep -qx outdated=yes '$OUT/restart.txt' && grep -qx needrestart_left_it=yes '$OUT/restart.txt'"
check "…systemd re-executed mid-install (systemctl daemon-reexec): the unit runs on" \
    "grep -qx reexec_left_it=yes '$OUT/restart.txt'"
check "…the unit restarted mid-install: the worker carries on, the first admin made with the password handed over" \
    "grep -qx restarted=yes '$OUT/restart.txt' && grep -q 'with the password chosen in setup' '$OUT/setup.log'"
check "…and the hand-off is gone once the run ended" "[ -z \"\$(R 'ls /run/fabric-setup 2>/dev/null')\" ]"
# no failed unit of sssd's or fabric's (2.1.6.95, 2.3.1.32 finding 18): `systemctl --failed`, ours only
OURS='^(sssd|fabric|nginx|openbao|keycloak|postgres|samba|bind9|adguard|stepca|step-ca|kea|freeradius|fluentbit|webui)[-.@]'
failed_ours() { R 'systemctl --failed --no-legend --plain' | awk '{print $1}' | grep -E "$OURS"; }
check "no failed sssd or fabric unit after setup (the host's join masked sssd's sockets, 2.1.6.95)" \
    "[ -z \"\$(failed_ours)\" ] && R 'systemctl is-enabled sssd-nss.socket' | grep -qx masked"
# as at a boot: sssd restarted and every socket unit started again (sockets.target)
R 'systemctl restart sssd && systemctl start sockets.target; sleep 5'
check "…and after sssd and the boot's sockets start again (as at a reboot)" \
    "[ -z \"\$(failed_ours)\" ] && R 'systemctl is-active sssd' | grep -qx active"
R 'fabricctl doctor' > "$OUT/doctor.log" 2>&1
check "doctor: all checks pass" "! grep -q '✗' '$OUT/doctor.log' && grep -q '✓' '$OUT/doctor.log'"
# one root shell: were sudo refused meanwhile, no later command could start sssd again (2.1.6.128, 2.3.1.65)
check "sudo reads the host's own files only, and works with sssd stopped" \
    "R \"systemctl stop sssd; runuser -u ${TARGET%@*} -- sudo -n true; s=\\\$?; systemctl start sssd; exit \\\$s\" \
     && R 'grep ^sudoers: /etc/nsswitch.conf' | grep -qxE 'sudoers: +files'"
check "fabric.target enabled and active" "R 'systemctl is-enabled fabric.target && systemctl is-active fabric.target' >/dev/null"
R 'fabricctl status' > "$OUT/status.log" 2>&1
check "every container healthy" "[ \"\$(grep -c ' healthy' '$OUT/status.log')\" -ge 7 ]"

NGINX_IP=$(R "python3 -c 'import yaml;print(yaml.safe_load(open(\"/opt/fabric/config/vars.yaml\"))[\"ip_nginx\"])'")
for f in certs_page_test.sh rfc2136_test.sh login_test.py; do put "$REPO/tests/sandbox/$f"; done
R "bash /tmp/certs_page_test.sh info.$DOMAIN ca.$DOMAIN $NGINX_IP $HOST_IP" > "$OUT/certs-page.log" 2>&1
check "certs page at info.<domain>/certs/: formats, CA identity, MIME, plain HTTP by name and IP, CRLs, ca.<domain> = Step-CA, certs.<domain> gone" \
    "! grep -q '^FAIL' '$OUT/certs-page.log' && [ \"\$(grep -c '^PASS' '$OUT/certs-page.log')\" -ge 25 ]"
check "LAN clients reach the certificate page over plain HTTP: http://$HOST_IP/certs/" \
    "curl -s --max-time 10 http://$HOST_IP/certs/root-ca.pem | grep -q 'BEGIN CERTIFICATE'"

BIND_PORT=$(R "awk '/^bind_dns_port:/ {print \$2}' /opt/fabric/config/vars.yaml")    # 5053 behind the DNS filter
R "bash /tmp/rfc2136_test.sh $HOST_IP $DOMAIN npm '$TSIG_SECRET' npm $BIND_PORT" > "$OUT/rfc2136.log" 2>&1
check "RFC2136 to BIND's port ($BIND_PORT) with the embedded TSIG key (npm): allowed name only, wrong keys refused" "grep -q '4 passed, 0 failed' '$OUT/rfc2136.log'"
# the DNS filter is on by default (2.1.12.3): the BIND resolver on 53 in front of BIND on 5053, Cloudflare over DoT,
# AdGuard's DNS filter list
check "DNS filter on by default: the resolver on 53 answers fabric's names, BIND behind it on 5053" \
    "R 'dig +short @$HOST_IP ns.$DOMAIN' | grep -qx $HOST_IP && R 'dig +short -p 5053 @$HOST_IP ns.$DOMAIN' | grep -qx $HOST_IP"
# AdGuard Home blocks (2.1.12.6): its answer, not the old engine's RPZ log
check "DNS filter: internet names resolve; an ad domain blocked by the AdGuard DNS filter list" \
    "R 'dig @$HOST_IP example.com' | grep -q 'status: NOERROR' && \
     R 'dig @$HOST_IP ads.doubleclick.net' | grep -q 'status: NXDOMAIN'"
# DNSSEC is validated somewhere on the way (1.12.3.2): a name whose signatures are broken is refused (2.3.1.19.3)
check "DNS filter: DNSSEC validated: a name with broken signatures (dnssec-failed.org) is refused" \
    "R 'dig @$HOST_IP +time=10 dnssec-failed.org' | grep -q 'status: SERVFAIL'"

echo "--- restricted sign-in (real Keycloak)"
cat > "$OUT/bob.py" <<'PY'
import sys, yaml
sys.path.insert(0, "/opt/fabric/lib")
from fabriclib.common.errors import ValidationError
from fabriclib.directory.create_person import create_person
v = yaml.safe_load(open("/opt/fabric/config/vars.yaml"))
try:                                      # a person of the site, not an admin; re-runs find bob there already
    create_person(v, "test", "bob", "Bob", "Test", "bob@example.invalid", source="test")
    print("bob created")
except ValidationError as e:
    print(f"bob: {e}")
PY
put "$OUT/bob.py"
R "python3 /tmp/bob.py" > "$OUT/bob.log" 2>&1
BOB_P12_PW=$(R 'fabricctl client-cert bob' 2>&1 | sed -n 's/^.p12 password (shown once): //p')
KIT=$(R "getent passwd $LOGIN | cut -d: -f6")/fabric-admin
# The admin and bob at their first sign-in (also on a re-run on the same machine): a new one-time password each,
# from fabric's own reset; the admin's into the login kit, as setup leaves it
put "$REPO/tests/host/reset_user.py"
ADMIN=$(R "awk '/^webui_admin_user:/{print \$2}' /opt/fabric/config/vars.yaml")
R "python3 /tmp/reset_user.py $ADMIN $KIT/initial-password.txt" > "$OUT/reset.log" 2>&1
R "python3 /tmp/reset_user.py bob /root/fabric-test-bob-password" >> "$OUT/reset.log" 2>&1
BOB_PW=$(R 'cat /root/fabric-test-bob-password; rm -f /root/fabric-test-bob-password')
# 0.6.1's default (2.1.6.23): no client certificate, a password only; the console's Security page there to raise them
R "SIGNIN_MODE=plain FABRIC_KIT=$KIT python3 /tmp/login_test.py /opt/fabric/config/vars.yaml bob '$BOB_PW' ''" \
    > "$OUT/login-plain.log" 2>&1
check "sign-in by default: no certificate asked, the admin in with a password only, a non-admin refused (2.1.6.23)" \
    "! grep -q '^FAIL' '$OUT/login-plain.log' && [ \"\$(grep -c '^PASS' '$OUT/login-plain.log')\" -ge 4 ]"
check "status shows the password-only sign-in as a relaxation (Rule 10, 2.1.6.23)" \
    "R 'fabricctl status' | grep -q 'signin_admin_second_factor: none'"

echo "--- raising sign-in security (fabricctl security raise: the apply and Keycloak, as the Security page does)"
R 'fabricctl security raise admin-2fa totp && fabricctl security raise client-cert on' > "$OUT/raise.log" 2>&1
# covers: cli:security.raise cli:security +
check "raise: TOTP for the admin tools and the client certificate, applied" \
    "[ \"\$(grep -c '^done: ' '$OUT/raise.log')\" -eq 2 ] && R 'fabricctl security' | grep -qE '^admin-2fa +totp' && \
     R 'fabricctl security' | grep -qE '^client-cert +on'"

echo "--- re-run and restart"
R 'fabricctl setup --non-interactive --yes' > "$OUT/setup2.log" 2>&1
check "setup re-run converges (no certificate re-issued); the kit gets the admin's .p12 now the console asks for one" \
    "grep -q 'fabric is ready' '$OUT/setup2.log' && ! grep -q ': issued' '$OUT/setup2.log' && \
     R 'test -s $KIT/$ADMIN.p12 && test -s $KIT/p12-password.txt'"
R "python3 /tmp/reset_user.py $ADMIN $KIT/initial-password.txt" >> "$OUT/reset.log" 2>&1
R "python3 /tmp/reset_user.py bob /root/fabric-test-bob-password" >> "$OUT/reset.log" 2>&1
BOB_PW=$(R 'cat /root/fabric-test-bob-password; rm -f /root/fabric-test-bob-password')
R "FABRIC_KIT=$KIT NEW_PERSON=dave$(date +%s) python3 /tmp/login_test.py /opt/fabric/config/vars.yaml bob '$BOB_PW' '$BOB_P12_PW'" > "$OUT/login.log" 2>&1
check "sign-in raised: admin in with TOTP; HTTP, missing/foreign certs, non-admin and borrowed certs refused" \
    "! grep -q '^FAIL' '$OUT/login.log' && [ \"\$(grep -c '^PASS' '$OUT/login.log')\" -ge 11 ]"
check "login kit in the admin's home ($KIT), secrets 0600" \
    "[ \"\$(R 'stat -c %a $KIT/p12-password.txt $KIT/initial-password.txt' | sort -u)\" = 600 ]"

echo "--- lowering (only on the host, the layer's name typed back at a terminal)"
R "printf 'nope\n' | script -qec 'fabricctl security lower client-cert' /dev/null; fabricctl security" > "$OUT/lower1.log" 2>&1
check "lower: a wrong name typed back changes nothing" "grep -qE '^client-cert +on' '$OUT/lower1.log'"
R "fabricctl security lower client-cert --yes" > "$OUT/lower2.log" 2>&1
# covers: cli:security.lower -
check "lower: --yes is refused" "grep -q 'never by --yes' '$OUT/lower2.log'"
R "printf 'client-cert\n' | script -qec 'fabricctl security lower client-cert' /dev/null" > "$OUT/lower3.log" 2>&1
R 'fabricctl doctor' > "$OUT/doctor-lowered.log" 2>&1
# covers: cli:security.lower ask:security.lower.confirm +
check "lower: the name typed back lowers it; doctor warns about it (and still passes)" \
    "grep -q '^done: ' '$OUT/lower3.log' && grep -q 'client-cert lowered: on -> off' '$OUT/doctor-lowered.log' && \
     ! grep -q '✗' '$OUT/doctor-lowered.log' && R \"grep -q 'SECURITY_LOWER' /opt/fabric/archive/audit.log\""
R 'fabricctl stop' > /dev/null 2>&1
check "fabricctl stop: DNS goes quiet" "! R 'dig +time=2 +tries=1 +short @$HOST_IP ns.$DOMAIN' | grep -qx $HOST_IP"
R 'fabricctl start' > /dev/null 2>&1
R 'fabricctl doctor' > "$OUT/doctor2.log" 2>&1
check "fabricctl start: back, doctor passes" "! grep -q '✗' '$OUT/doctor2.log' && grep -q '✓' '$OUT/doctor2.log'"

cat > "$OUT/argv_check.py" <<'PY'
import glob, sys
sys.path.insert(0, "/opt/fabric/lib")
from fabriclib.secrets.load_secrets import load_secrets   # the file, or OpenBao once imported
secrets = load_secrets("/opt/fabric/config/fabric-secrets.yml")
leaks = set()
for path in glob.glob("/proc/[0-9]*/cmdline"):
    try:
        argv = open(path, "rb").read().decode(errors="replace")
    except OSError:
        continue
    leaks.update(k for k, v in secrets.items() if isinstance(v, str) and len(v) >= 12 and v in argv)
print("LEAKS:", sorted(leaks) if leaks else "none")
PY
put "$OUT/argv_check.py"
check "no secret in any process's argv" "R 'python3 /tmp/argv_check.py' | grep -q 'LEAKS: none'"

if [ "${CLEANUP:-0}" = 1 ]; then
    # apt purge: apt cannot ask for a passphrase, so it bundles only to a schedule's public key (1.3.7.13); the
    # private key is the operator's, made here for the test only
    R 'umask 077; age-keygen -o /root/schedule.key 2>/dev/null; fabricctl backup schedule --time 03:00 --keep 7 --public-key "$(age-keygen -y /root/schedule.key)"' > "$OUT/schedule.log" 2>&1
    R 'DEBIAN_FRONTEND=noninteractive apt-get purge -y -q fabricctl' > "$OUT/uninstall.log" 2>&1
    check "apt purge: a cold bundle sealed to the schedule's key in /var/backups/fabric, fabric removed"         "R 'ls /var/backups/fabric/*-uninstall.fabric.tar' >/dev/null 2>&1 && ! R 'test -e /opt/fabric' && ! R 'dpkg -s fabricctl' >/dev/null 2>&1"
    check "apt purge: no failed sssd or fabric unit left, sssd's sockets unmasked again (2.1.6.95, finding 18)" \
        "[ -z \"\$(failed_ours)\" ] && ! R 'systemctl is-enabled sssd-nss.socket' | grep -qx masked"
fi
echo; echo "$PASS passed, $FAIL failed   (logs: $OUT)"
exit $FAIL
