#!/bin/bash
# -----------------------------------------------------------------------
# The lab's rebuild campaign (manual 3.1.5.17; decision 2.1.3.13; the acceptance test of design
# 1.3.7.16.5): an install whose AD domain is apart (ad.lab.test) is rebuilt as one whose AD domain is the domain's own
# name (lab.test), and what other machines hold of it keeps working with nothing changed on them. From Git Bash on
# gaming-23, after `start_lab.ps1 -Campaign rebuild` (rtr-1, ub24-1, ub26-2, each from its `clean` checkpoint). No
# Python runs here: every check runs on the lab VMs over SSH with the lab key.
#
#   DEB=<the branch's .deb> tests/lab/rebuild_campaign.sh
#   [ONLY="upgrades install proxies rebuild after renew" picks steps; all by default, each needs those before it]
#   [OLD=published: the old install is fabric as published (fabric's apt repository, 3.3.1.1), not DEB. Its state
#    and the proxies' certificates are made on that release; the rebuild step then upgrades it to DEB before the
#    bundle, which is 3.2.4.2's own step 1 and the route an owner with an install takes]
#
#   upgrades each VM's own apt upgrades, run and finished first (tests/host/wait_for_apt.sh, 3.1.2.9): a VM from an old
#            checkpoint upgrades systemd within minutes of its start and restarts its services. In run 3 that
#            restarted Caddy while the resolver was down, and Caddy stayed stopped; in run 1 it undid a DNS setting
#   install  fabric on ub24-1 from DEB with tests/lab/rebuild_vars.yaml (3.1.5.9); a person with her own password, an
#            admin's group with a grant, a host group with a sudo rule, a VLAN of the plan, a client with a secret
#            and an identity provider made by hand in Keycloak (tests/sandbox/rebuild_state.py); a DNS-01 key for
#            nginx (`fabricctl acme enroll nginx --dns`)
#   proxies  on ub26-2 (tests/lab/rebuild_proxies.sh): Caddy with certificates by HTTP-01, nginx with one by DNS-01,
#            both proxying to a name of the domain, and an app behind Caddy that signs people in through fabric. The
#            router keeps the old root, as a client that trusted it (tests/lab/rebuild_client.sh)
#   rebuild  on ub24-1, by 3.2.4.2: a bundle, copied off, uninstall, the carry-over's
#            settings and CA, setup in same-domain mode, then DNS, the plan, the people and single sign-on
#   after    nothing on ub26-2 or the router was touched: the same certificates served and accepted with the old
#            root, every record answering as before, the proxies reaching what they proxy to, the person signing in
#            to the app with the app's old secret; what the sandbox's rebuild proves, on a real host
#   renew    both proxies renew now: certbot by DNS-01 with its old TSIG key, Caddy by HTTP-01 with its old account
#
# Secrets are made on the VMs and pass between them only through a pipe of this script: never an argument, never a
# file on gaming-23. Afterwards the three VMs go back to `clean` (3.1.5.5).
# -----------------------------------------------------------------------
set -uo pipefail
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
F=10.88.0.10; P=10.88.0.21; C=10.88.0.2; D=lab.test
ONLY="${ONLY:-upgrades install proxies rebuild after renew}"
OUT="${FABRIC_TEST_OUT:-/tmp/fabric-tests}/rebuild-campaign"; mkdir -p "$OUT"
SSH=(-i "$HOME/.ssh/g23_lab" -o "UserKnownHostsFile=$HOME/fabric-lab/known_hosts" -o BatchMode=yes -o ConnectTimeout=20
     -o ServerAliveInterval=15 -o ServerAliveCountMax=4)
STATE='REBUILD_CAMS=10.88.40.0/24 REBUILD_CAM=10.88.40.5 python3 /root/rebuild_state.py'
PASS=0; FAIL=0
check() { if (set +o pipefail; eval "$2"); then echo "PASS $1"; PASS=$((PASS+1)); else echo "FAIL $1"; FAIL=$((FAIL+1)); fi; }
has() { case " $ONLY " in *" $1 "*) return 0 ;; *) return 1 ;; esac; }
# as root on a VM; its exit status is the command's (ssh's own notices about its key exchange are dropped)
on() { ssh "${SSH[@]}" "labadmin@$1" "sudo bash -c $(printf '%q' "$2")" \
           2> >(grep -v "post-quantum\|store now\|upgraded. See" >&2); }
# a file of this checkout onto a VM, root's: host, the file here, its path there, its mode
put() { ssh "${SSH[@]}" "labadmin@$1" "sudo install -m $4 /dev/stdin $3" < "$2"; }
# a file from one VM to another, through this pipe alone (a secret is never an argument or a file here)
pass() { ssh "${SSH[@]}" "labadmin@$1" "sudo cat $2" 2>/dev/null | ssh "${SSH[@]}" "labadmin@$3" "sudo install -m 0600 /dev/stdin $4"; }
# one value of the state rebuild_state.py wrote: the file, a Python expression over s
# (read on the fabric VM: no Python runs here)
state() { ssh "${SSH[@]}" "labadmin@$F" "python3 -c 'import json,sys; s=json.load(sys.stdin); print($2)'" < "$1" 2>/dev/null; }
same() { [ "$(state "$OUT/before.json" "$1")" = "$(state "$OUT/after.json" "$1")" ] && [ -n "$(state "$OUT/after.json" "$1")" ]; }
# the client's line for one name: the file, "caddy.lab.test:443", verify | serial
seen() {
    local line; line=$(grep "^tls $2 " "$1" | head -1)
    case "$3" in verify) echo "$line" | sed 's/.* verify=\([^ ]*\) .*/\1/' ;; *) echo "${line##*serial=}" ;; esac
}
signin() { on "$F" "curl -sS --max-time 40 --cacert /root/fabric-old-root.crt --data-urlencode username=alice \
                    --data-urlencode password@/root/person-pw https://app.$D/login"; }
[ -z "${DEB:-}" ] && has install && { echo "refused: DEB names no package (3.1.5.9 step 1)" >&2; exit 2; }

if has upgrades; then
    echo "--- upgrades: each VM's own apt upgrades, before anything is installed"
    # wait_for_apt's own ssh, with the lab's list of known hosts
    ssh() { command ssh -o "UserKnownHostsFile=$HOME/fabric-lab/known_hosts" "$@"; }
    # shellcheck source=tests/host/wait_for_apt.sh
    . "$REPO/tests/host/wait_for_apt.sh"
    # a VM just started refuses logins while it boots (pam_nologin): run 5 began a minute after start_lab.ps1, the
    # router closed every connection and its wait gave up. Up to 5 minutes for each to take a login, then the wait
    for ip in "$C" "$F" "$P"; do
        ( for _ in $(seq 1 30); do on "$ip" true 2>/dev/null && break; sleep 10; done
          TARGET="labadmin@$ip" KEY="$HOME/.ssh/g23_lab" wait_for_apt ) > "$OUT/apt-$ip.log" 2>&1 &
    done
    wait
    unset -f ssh
    check "every VM's own apt upgrades are done (they restart services, and once stopped Caddy for good)" \
        "for ip in $C $F $P; do grep -q 'done after' '$OUT/apt-'\$ip.log || exit 1; done"
    [ "$FAIL" -eq 0 ] || { echo "the VMs are not settled: nothing was installed"; echo; echo "$PASS passed, $FAIL failed"; exit 1; }
fi

if has install; then
    echo "--- install: the old install, its AD domain apart (ad.$D)"
    if [ "${OLD:-build}" = published ]; then
        put "$F" "$REPO/tests/lab/rebuild_vars.yaml" /root/lab-vars.yaml 0600
        # 3.3.1.1's own commands, then setup unattended as install_dev_build.sh runs it
        on "$F" 'umask 077; [ -s /root/lab-admin-pw ] || printf "Lab-%s\n" "$(openssl rand -hex 12)" > /root/lab-admin-pw
                 wget -qO- https://archdukejim.github.io/fabric-ctl/public.key \
                     | gpg --dearmor --yes -o /usr/share/keyrings/fabric-archive-keyring.gpg
                 chmod 0644 /usr/share/keyrings/fabric-archive-keyring.gpg
                 echo "deb [signed-by=/usr/share/keyrings/fabric-archive-keyring.gpg] https://archdukejim.github.io/fabric-ctl stable main" \
                     > /etc/apt/sources.list.d/fabric.list
                 apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq fabricctl >/dev/null
                 echo "published: $(dpkg-query -W -f "\${Version}" fabricctl)"
                 fabricctl setup --file /root/lab-vars.yaml --non-interactive --yes --approve all \
                     --admin-password-file /root/lab-admin-pw > /tmp/lab-setup.log 2>&1
                 echo "setup exit $?"; tail -5 /tmp/lab-setup.log
                 grep -q "fabric is ready" /tmp/lab-setup.log && echo "fabric is ready on the published release"' \
            > "$OUT/install.log" 2>&1
        check "the old install is fabric as published, a release and not this build" \
            "grep -Eq '^published: [0-9]+\.[0-9]+\.[0-9]+\$' '$OUT/install.log'"
    else
        bash "$REPO/scripts/lab/install_dev_build.sh" "$F" "$DEB" "$REPO/tests/lab/rebuild_vars.yaml" > "$OUT/install.log" 2>&1
    fi
    check "the old install is ready, its AD domain apart" \
        "grep -q 'fabric is ready on' '$OUT/install.log' && on $F 'grep -qx \"ad_domain: ad.$D\" /opt/fabric/config/vars.yaml'"
    on "$F" 'umask 077
             for f in person-pw bundle-pw; do [ -s /root/$f ] || printf "Rb7-%s\n" "$(openssl rand -hex 12)" > /root/$f; done
             [ -s /root/client-secret ] || printf "cs-%s\n" "$(openssl rand -hex 16)" > /root/client-secret'
    put "$F" "$REPO/tests/sandbox/rebuild_state.py" /root/rebuild_state.py 0600
    on "$F" "$STATE prepare" > "$OUT/prepare.log" 2>&1
    check "a person with her own password, an admin's group, a grant, a sudo rule, a VLAN, a client and an identity provider" \
        "grep -q '^prepared' '$OUT/prepare.log'"
    on "$F" 'fabricctl acme enroll nginx --dns' > "$OUT/enroll.log" 2>&1
    check "nginx's machine is enrolled for DNS-01, with a key of its own" \
        "grep -q 'DNS-01 key acme-nginx' '$OUT/enroll.log' && on $F 'test -s /opt/acme-nginx/rfc2136.ini'"
    on "$F" 'install -m 0600 /opt/stepca/data/certs/root_ca.crt /root/fabric-old-root.crt'
fi

if has proxies; then
    echo "--- proxies: Caddy (HTTP-01), nginx (DNS-01) and an app on $P; the router keeps the old root"
    pass "$F" /opt/stepca/data/certs/root_ca.crt "$P" /root/fabric-root.crt
    pass "$F" /opt/stepca/data/certs/root_ca.crt "$C" /root/fabric-old-root.crt
    pass "$F" /opt/acme-nginx/rfc2136.ini "$P" /root/rfc2136.ini
    pass "$F" /root/client-secret "$P" /root/client-secret
    put "$P" "$REPO/tests/lab/rebuild_app.py" /root/rebuild_app.py 0600
    put "$P" "$REPO/tests/lab/rebuild_proxies.sh" /root/rebuild_proxies.sh 0700
    put "$C" "$REPO/tests/lab/rebuild_client.sh" /root/rebuild_client.sh 0700
    on "$P" "bash /root/rebuild_proxies.sh setup $D $F" > "$OUT/proxies.log" 2>&1
    check "both proxies got their certificates from fabric's ACME and serve" "grep -qx 'proxies ready' '$OUT/proxies.log'"
    on "$C" "bash /root/rebuild_client.sh $D $F" > "$OUT/client-before.txt" 2>&1
    check "a client that trusts fabric's root accepts all three certificates, and the proxies reach what they proxy to" \
        "[ \"\$(grep -c '^tls .* verify=0 serial=[0-9A-F]' '$OUT/client-before.txt')\" = 3 ] \
         && [ \"\$(grep -c '^page .*rebuild-backend' '$OUT/client-before.txt')\" = 2 ] \
         && grep -q '^page app.$D:443 .*rebuild-app' '$OUT/client-before.txt'"
    signin > "$OUT/app-before.json" 2> "$OUT/app-before.err"
    check "the old install: the person signs in to the app behind Caddy, through fabric, and the app sees her group" \
        "grep -q '\"user\": \"alice\"' '$OUT/app-before.json' && grep -q '\"groups\": \[[^]]*\"crew\"' '$OUT/app-before.json'"
    on "$F" "$STATE read" > "$OUT/before.json" 2> "$OUT/before.err"
    check "the old install: she signs in through Keycloak and binds to the directory" \
        "[ \"\$(state '$OUT/before.json' 's[\"token\"][0]')\" = 200 ] \
         && [ \"\$(state '$OUT/before.json' 's[\"person binds with her password\"]')\" = signed-in ]"
fi

if has rebuild; then
    if [ "${OLD:-build}" = published ]; then
        echo "--- upgrade: the old install to this build, before its bundle (3.2.4.2 step 1)"
        ssh "${SSH[@]}" "labadmin@$F" "cat > /tmp/fabricctl.deb" < "$DEB"
        on "$F" 'DEBIAN_FRONTEND=noninteractive apt-get install -y -qq /tmp/fabricctl.deb >/dev/null
                 echo "upgraded: $(dpkg-query -W -f "\${Version}" fabricctl)"
                 fabricctl setup --non-interactive --yes --approve all > /tmp/lab-upgrade.log 2>&1
                 echo "setup exit $?"; tail -5 /tmp/lab-upgrade.log
                 grep -q "fabric is ready" /tmp/lab-upgrade.log && echo "fabric is ready on this build"' \
            > "$OUT/upgrade.log" 2>&1
        check "the old install is upgraded to this build (a development version), and ready" \
            "grep -q '^upgraded: .*git' '$OUT/upgrade.log' && grep -q 'fabric is ready on this build' '$OUT/upgrade.log'"
        on "$C" "bash /root/rebuild_client.sh $D $F" > "$OUT/client-upgraded.txt" 2>&1
        check "after the upgrade the proxies still serve what they served, and the person still signs in to the app" \
            "[ \"\$(seen '$OUT/client-upgraded.txt' caddy.$D:443 serial)\" = \"\$(seen '$OUT/client-before.txt' caddy.$D:443 serial)\" ] \
             && [ \"\$(seen '$OUT/client-upgraded.txt' nginx.$D:8443 verify)\" = 0 ] && signin | grep -q '\"user\": \"alice\"'"
    fi
    echo "--- rebuild: a bundle, uninstall, the settings and the CA carried, setup in same-domain mode, the rest carried"
    on "$F" 'fabricctl backup --key-stdin < /root/bundle-pw' > "$OUT/backup.log" 2>&1
    on "$F" 'mkdir -p /root/kept && cp "$(ls -t /var/backups/fabric/*-manual.fabric.tar | head -1)" /root/kept/'
    B=$(on "$F" 'ls -t /root/kept/*-manual.fabric.tar 2>/dev/null | head -1')
    check "a bundle is made and copied off, holding the people and the realm" \
        "[ -n '$B' ] && ! grep -q 'holds no people\|holds no realm' '$OUT/backup.log'"
    [ -n "$B" ] || { echo "no bundle: nothing is uninstalled"; echo; echo "$PASS passed, $((FAIL+1)) failed"; exit 1; }
    on "$F" 'fabricctl uninstall --yes --no-backup' > "$OUT/uninstall.log" 2>&1
    check "fabric is uninstalled, the package kept" \
        "! on $F 'test -e /opt/fabric/config/vars.yaml' && on $F 'command -v fabricctl' >/dev/null"
    on "$C" "bash /root/rebuild_client.sh $D $F" > "$OUT/client-during.txt" 2>&1
    check "while fabric is gone its names do not answer (the proxies are as they were)" \
        "! grep -q '^dns caddy.$D 10' '$OUT/client-during.txt'"
    on "$F" "fabricctl carry-over plan $B --key-file /root/bundle-pw" > "$OUT/plan.log" 2>&1
    on "$F" "fabricctl carry-over run $B --yes --key-file /root/bundle-pw" > "$OUT/carry-before.log" 2>&1
    check "before setup: the settings file is written and the CA put in place" \
        "grep -q 'settings written to /root/fabric-carry-over/vars.yaml' '$OUT/carry-before.log' \
         && grep -q 'the CA put in place' '$OUT/carry-before.log'"
    # what setup asks and the carry-over never brings (3.2.4.2), answered in the file
    on "$F" "umask 077; { cat /root/fabric-carry-over/vars.yaml
             printf 'domain: $D\nhostname: g23-vm-ub24-1\nhost_ip: $F\nlan_cidr: 10.88.0.0/24\nlan_gateway: $C\n'
             printf 'ad_domain: $D\nad_same_domain_ack: true\n'; } > /root/vars-new.yaml"
    on "$F" 'fabricctl setup --file /root/vars-new.yaml --non-interactive --yes --approve all \
             --admin-password-file /root/lab-admin-pw > /tmp/lab-setup-new.log 2>&1; tail -4 /tmp/lab-setup-new.log' \
        > "$OUT/setup-new.log" 2>&1
    check "the new install: setup completes in same-domain mode, on the carried CA" \
        "on $F 'grep -q \"fabric is ready\" /tmp/lab-setup-new.log && grep -qx \"ad_domain: $D\" /opt/fabric/config/vars.yaml'"
    on "$F" "fabricctl carry-over run $B --yes --key-file /root/bundle-pw" > "$OUT/carry-after.log" 2>&1
    check "the old domain's machine is listed as still to join" \
        "grep -q '  left: machine lab-pc' '$OUT/carry-after.log'"
    check "the run carries dns, the address plan, people and signin" \
        "grep -q '  dns: ' '$OUT/carry-after.log' && grep -q '  plan: ' '$OUT/carry-after.log' \
         && grep -q '  people: ' '$OUT/carry-after.log' && grep -q '  signin: the realm carried whole' '$OUT/carry-after.log'"
fi

if has after; then
    echo "--- after: nothing on the proxies' machine or the client was touched"
    on "$C" "bash /root/rebuild_client.sh $D $F" > "$OUT/client-after.txt" 2>&1
    check "every record of the old zone answers the same, and the text at the domain's own name" \
        "[ \"\$(grep '^dns ' '$OUT/client-before.txt')\" = \"\$(grep '^dns ' '$OUT/client-after.txt')\" ] \
         && grep -q '^dns caddy.$D $P' '$OUT/client-after.txt'"
    check "each proxy still serves its certificate, and a client that trusted the old root trusts it" \
        "[ \"\$(grep '^tls ' '$OUT/client-before.txt')\" = \"\$(grep '^tls ' '$OUT/client-after.txt')\" ] \
         && [ \"\$(grep -c '^tls .* verify=0 ' '$OUT/client-after.txt')\" = 3 ]"
    check "each proxy reaches what it proxies to, by its name of the domain" \
        "[ \"\$(grep -c '^page .*rebuild-backend' '$OUT/client-after.txt')\" = 2 ]"
    signin > "$OUT/app-after.json" 2> "$OUT/app-after.err"
    check "the carried person signs in to the app with the app's old client secret, and is who she was (the same groups)" \
        "grep -q '\"user\": \"alice\"' '$OUT/app-after.json' && cmp -s '$OUT/app-before.json' '$OUT/app-after.json'"
    on "$F" "$STATE read" > "$OUT/after.json" 2> "$OUT/after.err"
    check "the AD domain is the domain's own name now" \
        "[ \"\$(state '$OUT/before.json' 's[\"ad_domain\"]')\" = ad.$D ] && [ \"\$(state '$OUT/after.json' 's[\"ad_domain\"]')\" = $D ]"
    check "kept: the root CA, the realm's signing keys, the client's secret, the identity provider" \
        "same 's[\"root\"]' && same 's[\"signing keys\"]' && [ \"\$(state '$OUT/after.json' 's[\"client secret is the known one\"]')\" = True ] \
         && [ \"\$(state '$OUT/after.json' 's[\"identity provider\"]')\" = True ]"
    check "kept: the person's ids and password, her group, the grant, the sudo rule, the plan, the password policy" \
        "same 's[\"person\"][\"uidNumber\"]' && same 's[\"group\"][\"gidNumber\"]' && same 's[\"grant\"]' && same 's[\"sudo rule\"]' \
         && same 's[\"plan\"]' && same 's[\"password policy in the domain\"]' \
         && [ \"\$(state '$OUT/after.json' 's[\"person binds with her password\"]')\" = signed-in ]"
    check "negative: the password Keycloak read the old directory with opens nothing in the new one" \
        "[ \"\$(state '$OUT/before.json' 's[\"old directory password binds\"]')\" = signed-in ] \
         && [ \"\$(state '$OUT/after.json' 's[\"old directory password binds\"]')\" = refused ]"
    on "$F" 'fabricctl doctor' > "$OUT/doctor.log" 2>&1
    check "doctor passes after the rebuild" "! grep -q '✗' '$OUT/doctor.log' && grep -q '✓' '$OUT/doctor.log'"
    grep '✗' "$OUT/doctor.log" 2>/dev/null | sed 's/^/    doctor: /'
fi

if has renew; then
    echo "--- renew: both proxies renew now, with what they held before the rebuild"
    on "$P" "bash /root/rebuild_proxies.sh renew $D" > "$OUT/renew.log" 2>&1
    check "certbot renews by DNS-01 with its old TSIG key, and Caddy asks again with its old ACME account" \
        "grep -qx renewed '$OUT/renew.log'"
    for _ in $(seq 1 30); do
        on "$C" "bash /root/rebuild_client.sh $D $F" > "$OUT/client-renewed.txt" 2>&1
        new=$(seen "$OUT/client-renewed.txt" "caddy.$D:443" serial)
        [ -n "$new" ] && [ "$new" != none ] && [ "$new" != "$(seen "$OUT/client-before.txt" "caddy.$D:443" serial)" ] && break
        sleep 5
    done
    for at in "caddy.$D:443 HTTP-01" "nginx.$D:8443 DNS-01"; do
        name="${at%% *}"
        check "${name%%.*} serves a new certificate (${at##* }), and the client with the old root trusts it" \
            "[ \"\$(seen '$OUT/client-renewed.txt' '$name' verify)\" = 0 ] \
             && [ \"\$(seen '$OUT/client-renewed.txt' '$name' serial)\" != \"\$(seen '$OUT/client-before.txt' '$name' serial)\" ]"
    done
    check "the app's certificate, not renewed, is still the one from before the rebuild" \
        "[ \"\$(seen '$OUT/client-renewed.txt' 'app.$D:443' serial)\" = \"\$(seen '$OUT/client-before.txt' 'app.$D:443' serial)\" ]"
fi

echo
echo "$PASS passed, $FAIL failed"
echo "(the results are in $OUT; the three VMs go back to clean, 3.1.5.5)"
[ "$FAIL" -eq 0 ]
