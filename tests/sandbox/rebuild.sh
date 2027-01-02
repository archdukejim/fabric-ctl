#!/bin/bash
# -----------------------------------------------------------------------
# The rebuild under another AD domain, end to end (manual 3.2.4.2, 1.3.7.16): in a
# disposable systemd + Docker sandbox (the sandbox suite's image, its own name, network and Docker volume),
#   this checkout's package -> setup with the AD domain apart (ad.lan.test) -> a person with her own password, an
#   admin's group with a grant, a host group with a sudo rule, a VLAN and an address of the plan, a RADIUS client,
#   records, a TSIG key, a client and an identity provider made by hand in Keycloak
#   -> a bundle -> uninstall -> carry-over (settings, pki) -> setup in same-domain mode (lan.test)
#   -> carry-over (dns, plan, people, signin, machines)
#   -> the same CA, the same answers, the key's secret, the person's ids and password, the client's secret, the
#      realm's signing keys; a second run adding nothing; doctor.
#
#   sudo tests/sandbox/rebuild.sh            (KEEP=1 leaves the sandbox running)
#   sudo ROUTE=question tests/sandbox/rebuild.sh     the same rebuild through setup's own question, answered in a
#                                                    terminal (answer_setup.py): one run in place of the carry-over's
#                                                    commands around setup (1.3.7.16.4 as built)
#
# Shares the sandbox suite's lock: never runs beside it. Needs privileged Docker.
# -----------------------------------------------------------------------
set -uo pipefail
exec 9>/tmp/fabric-sandbox-suite.lock
flock -n 9 || { echo "another sandbox run is active; refusing to start" >&2; exit 2; }
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="${FABRIC_TEST_OUT:-/tmp/fabric-tests}/rebuild"
NAME=fabric-rebuild
NET=fabric-rebuild-net
VOL=fabric-rebuild-docker
SUBNET=10.81.0.0/24
IP=10.81.0.10
BIND_PORT=5053                      # dns_filter: bind moves BIND off 53
PASS=0; FAIL=0
check() { if (set +o pipefail; eval "$2"); then echo "PASS $1"; PASS=$((PASS+1)); else echo "FAIL $1"; FAIL=$((FAIL+1)); fi; }
in_box() { docker exec "$NAME" bash -lc "$*"; }
# one value of the state a run of rebuild_state.py wrote: $1 the file, $2 a Python expression over s
state() { python3 -c "import json,sys; s=json.load(open('$1')); print($2)" 2>/dev/null; }
cleanup() {
    [ -n "${KEEP:-}" ] && { echo "(kept: docker exec -it $NAME bash)"; return; }
    docker rm -f "$NAME" >/dev/null 2>&1; docker network rm "$NET" >/dev/null 2>&1; docker volume rm "$VOL" >/dev/null 2>&1
}
docker rm -f "$NAME" >/dev/null 2>&1; docker network rm "$NET" >/dev/null 2>&1; docker volume rm "$VOL" >/dev/null 2>&1
rm -rf "$OUT"; mkdir -p "$OUT"
trap cleanup EXIT

DEB=$(OUT="$OUT/dist" bash "$REPO/packaging/deb/build-deb.sh") || { echo "FAIL package build"; exit 1; }
docker build -q -t fabric/sandbox:local "$REPO/tests/sandbox" >/dev/null || { echo "FAIL sandbox image"; exit 1; }
docker network create --subnet "$SUBNET" --gateway 10.81.0.1 "$NET" >/dev/null
# cgroupns=private, no host cgroup mount: as the sandbox suite (its systemd must never see the host's cgroup tree)
docker run -d --name "$NAME" --hostname fabric-sbx --privileged --cgroupns=private -v "$VOL:/var/lib/docker" \
  --tmpfs /run --tmpfs /run/lock --network "$NET" --ip "$IP" fabric/sandbox:local >/dev/null
for _ in $(seq 1 30); do in_box 'systemctl is-system-running 2>/dev/null' | grep -qE 'running|degraded' && break; sleep 2; done
in_box 'mkdir -p /etc/docker && echo "{\"features\": {\"containerd-snapshotter\": false}, \"storage-driver\": \"overlay2\"}" > /etc/docker/daemon.json'
docker cp "$DEB" "$NAME:/root/fabricctl.deb"
for f in rebuild_state.py rfc2136_test.sh; do docker cp "$REPO/tests/sandbox/$f" "$NAME:/root/$f"; done
# the test's own secrets, handed over in root-only files (never on a command line, 2.1.6.33)
TSIG_SECRET=$(openssl rand -base64 32)
( umask 077; printf '%s\n' "Rb7-$(openssl rand -hex 12)" > "$OUT/admin-pw"; printf '%s\n' "Bk7-$(openssl rand -hex 12)" > "$OUT/bundle-pw"
  printf '%s\n' "Al9-$(openssl rand -hex 12)" > "$OUT/person-pw"; printf '%s\n' "cs-$(openssl rand -hex 16)" > "$OUT/client-secret" )
for f in admin-pw bundle-pw person-pw client-secret; do docker cp "$OUT/$f" "$NAME:/root/$f"; done
t2136() { in_box "bash /root/rfc2136_test.sh $IP lan.test npm '$TSIG_SECRET' npm $BIND_PORT" 2>&1 | tail -1; }
answer() { in_box "dig +short +time=3 -p $BIND_PORT @$IP $*" | tr '\n' ' '; }

echo "--- the old install: the AD domain apart (ad.lan.test)"
in_box 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq /root/fabricctl.deb' > "$OUT/apt.log" 2>&1
cat > "$OUT/vars.yaml" <<VARS
domain: lan.test
hostname: fabric-sbx
host_ip: $IP
lan_cidr: $SUBNET
lan_gateway: 10.81.0.1
friendly_name: Rebuild test
ad_domain: ad.lan.test
ad_password_policy: {minimum_length: 14, complexity: true, history: 24, minimum_age_days: 0, maximum_age_days: 0, lockout_threshold: 10, lockout_minutes: 15, lockout_window_minutes: 15}
install_keycloak: true
install_webui: true
webui_admin_user: pat.admin
webui_admin_first_name: Pat
webui_admin_last_name: Example
webui_admin_email: pat@lan.test
dns_filter: bind
ntp_set_clock: false        # the sandbox shares the PC's kernel clock
tsig_keys:
- { name: npm, records: [npm], secret: "$TSIG_SECRET", acls: [npm-updaters] }
radius_clients:                # an access point: it holds its copy of the shared secret fabric makes
- { name: ap-hall, address: 10.81.0.40 }
dns:
  dynamic_zone_var:            # replaces the default zone entry: zone_authority kept (else no ns.<domain>)
    zone_authority: true
    A: [{ name: nas, ip: 10.81.0.20 }, { name: "@", ip: 10.81.0.21 }]
    CNAME: [{ name: files, canonical: nas }]
    TXT: [{ name: "@", text: "rebuild-proof=1" }]
  extra.test:
    zone_authority: true
    A: [{ name: printer, ip: 10.81.0.30 }]
VARS
docker cp "$OUT/vars.yaml" "$NAME:/root/vars.yaml"
in_box 'fabricctl setup --file /root/vars.yaml --non-interactive --yes --approve all --admin-password-file /root/admin-pw' \
    > "$OUT/setup-old.log" 2>&1
check "the old install: setup completes, the AD domain apart" \
    "grep -q 'fabric is ready' '$OUT/setup-old.log' && in_box 'grep -qx \"ad_domain: ad.lan.test\" /opt/fabric/config/vars.yaml'"
in_box 'python3 /root/rebuild_state.py prepare' > "$OUT/prepare.log" 2>&1
check "a person with her own password, an admin's group, a client and an identity provider made by hand" \
    "grep -q '^prepared' '$OUT/prepare.log'"
in_box 'python3 /root/rebuild_state.py read' > "$OUT/before.json" 2> "$OUT/before.err"
check "the old install: she signs in through Keycloak with her password (a token by the hand-made client), and binds to the directory" \
    "[ \"\$(state '$OUT/before.json' 's[\"token\"][0]')\" = 200 ] && [ \"\$(state '$OUT/before.json' 's[\"person binds with her password\"]')\" = signed-in ]"
check "the old install: its records answer and the TSIG key proves its name" \
    "[ \"\$(answer nas.lan.test)\" = '10.81.0.20 ' ] && [ \"\$(answer printer.extra.test)\" = '10.81.0.30 ' ] \
     && [ \"\$(t2136)\" = '4 passed, 0 failed' ]"

echo "--- step 2 to 4: a bundle, copied off, fabric uninstalled (the package kept)"
in_box 'fabricctl backup --key-stdin < /root/bundle-pw' > "$OUT/backup.log" 2>&1
B=$(in_box 'ls -t /var/backups/fabric/*-manual.fabric.tar 2>/dev/null | head -1')
check "a bundle is made, holding the people and the realm for a carry-over" \
    "[ -n '$B' ] && ! grep -q 'holds no people\|holds no realm' '$OUT/backup.log'"
in_box "mkdir -p /root/kept && cp '$B' /root/kept/"
B="/root/kept/$(basename "$B")"
in_box 'fabricctl uninstall --yes --no-backup' > "$OUT/uninstall.log" 2>&1
check "fabric is uninstalled, the package kept" "! in_box 'test -e /opt/fabric/config/vars.yaml' && in_box 'command -v fabricctl' >/dev/null"

if [ "${ROUTE:-commands}" = question ]; then
echo "--- step 5 to 8 as one run: setup's own question, answered in a terminal (1.3.7.16.4 as built)"
# what a person types: yes to the carry-over, the bundle and its key, yes at its plan, the host's own settings
# (3.2.4.2 step 7), the first administrator's password, and Proceed. Every other question gets Enter, its default:
# the domain too, whose default is the old install's
cat > "$OUT/rules.json" <<RULES
[["Carry over from an install that exists", "y"],
 ["The bundle: its number", "$B"],
 ["The bundle's passphrase", {"file": "/root/bundle-pw"}],
 ["Carry these over", "y"],
 ["This host's name", "fabric-sbx"],
 ["This host's LAN address", "$IP"],
 ["LAN subnet \\\\(CIDR\\\\)", "$SUBNET"],
 ["LAN gateway", "10.81.0.1"],
 ["Password for .*not shown", {"file": "/root/admin-pw"}],
 ["The same again", {"file": "/root/admin-pw"}],
 ["\\\\[P\\\\]roceed.*\\\\[Q\\\\]uit", "p", "last"]]
RULES
docker cp "$OUT/rules.json" "$NAME:/root/rules.json"
docker cp "$REPO/tests/sandbox/answer_setup.py" "$NAME:/root/answer_setup.py"
# covers: ask:setup.carry_over ask:carry_over.bundle ask:carry_over.key ask:carry_over.start +
in_box 'python3 /root/answer_setup.py /root/rules.json /root/setup-question.log' > "$OUT/answers.log" 2>&1
echo "setup's exit status: $?" >> "$OUT/answers.log"
docker cp "$NAME:/root/setup-question.log" "$OUT/setup-new.log"
in_box 'cat /opt/fabric/config/setup-run.yaml' > "$OUT/setup-run.yaml" 2>/dev/null
# the checks below read the commands' three logs: on this route all of it is the one terminal's
for f in plan carry-before plan-after carry-after; do cp "$OUT/setup-new.log" "$OUT/$f.log"; done
check "the domain is asked with the old install's as its default, and Enter keeps it" \
    "grep -q 'DNS domain .*\[lan.test\]: -> (Enter)' '$OUT/answers.log' && in_box 'grep -qx \"domain: lan.test\" /opt/fabric/config/vars.yaml'"
check "setup asks the carry-over, its bundle, its key and its yes, and ends well" \
    "grep -q 'Carry over from an install that exists' '$OUT/answers.log' && grep -q 'The bundle: its number' '$OUT/answers.log' \
     && grep -q 'Carry these over' '$OUT/answers.log' && grep -qx \"setup's exit status: 0\" '$OUT/answers.log'"
check "the plan of every part is shown before the yes, then the settings and the CA are carried" \
    "grep -q '^settings:' '$OUT/setup-new.log' && grep -q '^people:' '$OUT/setup-new.log' \
     && grep -q 'settings written to /root/fabric-carry-over/vars.yaml' '$OUT/setup-new.log' \
     && grep -q 'the CA put in place' '$OUT/setup-new.log'"
check "the new install: setup completes in same-domain mode, on the carried CA" \
    "grep -q 'fabric is ready' '$OUT/setup-new.log' && in_box 'grep -qx \"ad_domain: lan.test\" /opt/fabric/config/vars.yaml'"
check "the rest is carried by setup's own run once its last step is done, and the run's record says so" \
    "grep -q 'carrying over the rest from' '$OUT/setup-new.log' && grep -q '  dns: ' '$OUT/setup-new.log' \
     && grep -q '  people: ' '$OUT/setup-new.log' && grep -q '  signin: the realm carried whole' '$OUT/setup-new.log' \
     && grep -qx 'state: done' '$OUT/setup-run.yaml' \
     && awk '/^carried:/{c=1;next} /^[^ ]/{c=0} c && /^  state: done/{f=1} END{exit !f}' '$OUT/setup-run.yaml'"
check "the bundle's key is in no record, no log and no file left behind" \
    "! grep -qF \"\$(cat '$OUT/bundle-pw')\" '$OUT/setup-new.log' '$OUT/answers.log' \
     && ! in_box 'grep -rqF \"\$(cat /root/bundle-pw)\" /opt/fabric/config /run/fabric-setup 2>/dev/null'"
else
echo "--- step 5 to 7: the plan, the settings and the CA carried, setup in same-domain mode"
# covers: cli:carry-over.plan +
in_box "fabricctl carry-over plan $B --key-file /root/bundle-pw" > "$OUT/plan.log" 2>&1
check "the plan names every part and changes nothing" \
    "grep -q '^settings:' '$OUT/plan.log' && grep -q 'the CA put in place whole' '$OUT/plan.log' \
     && grep -q '^people:' '$OUT/plan.log' && grep -q '^signin:' '$OUT/plan.log' && ! in_box 'test -e /root/fabric-carry-over'"
# covers: cli:carry-over.run +
in_box "fabricctl carry-over run $B --yes --key-file /root/bundle-pw" > "$OUT/carry-before.log" 2>&1
check "before setup: the settings file is written and the CA put in place" \
    "grep -q 'settings written to /root/fabric-carry-over/vars.yaml' '$OUT/carry-before.log' \
     && grep -q 'the CA put in place' '$OUT/carry-before.log' && in_box 'test -s /opt/stepca/data/certs/root_ca.crt'"
check "the settings file names neither the old AD domain nor the host" \
    "! in_box 'grep -qE \"^(ad_domain|domain|host_ip|hostname|dc_name):\" /root/fabric-carry-over/vars.yaml'"
# what setup asks and the carry-over never brings (3.2.4.2 step 7), answered in the file
in_box "{ cat /root/fabric-carry-over/vars.yaml; printf 'domain: lan.test\nhostname: fabric-sbx\nhost_ip: $IP\nlan_cidr: $SUBNET\nlan_gateway: 10.81.0.1\nad_domain: lan.test\n'; } > /root/vars-new.yaml"
in_box 'fabricctl setup --file /root/vars-new.yaml --non-interactive --yes --approve all --admin-password-file /root/admin-pw' \
    > "$OUT/setup-new.log" 2>&1
check "the new install: setup completes in same-domain mode, on the carried CA" \
    "grep -q 'fabric is ready' '$OUT/setup-new.log' && in_box 'grep -qx \"ad_domain: lan.test\" /opt/fabric/config/vars.yaml'"

echo "--- step 8: DNS, the people and single sign-on carried"
in_box "fabricctl carry-over plan $B --key-file /root/bundle-pw" > "$OUT/plan-after.log" 2>&1
check "the plan on the set-up install: the records, the person, the group, the realm's client; nothing made yet" \
    "grep -q 'add: person alice' '$OUT/plan-after.log' && grep -q 'add: group crew' '$OUT/plan-after.log' \
     && grep -q 'add: subnet cams (10.81.20.0/24)' '$OUT/plan-after.log' && grep -q 'add: grant crew-desks' '$OUT/plan-after.log' \
     && grep -q 'carry: client rebuild-app (with its secret)' '$OUT/plan-after.log' \
     && grep -q 'second factors' '$OUT/plan-after.log' && [ -z \"\$(answer nas.lan.test)\" ]"
in_box "fabricctl carry-over run $B --yes --key-file /root/bundle-pw" > "$OUT/carry-after.log" 2>&1
check "the run carries dns, the address plan, people and signin" \
    "grep -q '  dns: ' '$OUT/carry-after.log' && grep -q '  people: ' '$OUT/carry-after.log' \
     && grep -q '  signin: the realm carried whole' '$OUT/carry-after.log'"
check "the old domain's machine is listed as still to join, and none was made here; fabric's own host is not listed" \
    "grep -q '  machines: 1 still to join this domain' '$OUT/carry-after.log' \
     && grep -q '  left: machine lab-pc (desktop) . it is still joined to the old domain' '$OUT/carry-after.log' \
     && ! grep -q 'left: machine fabric-sbx' '$OUT/carry-after.log'"
fi
in_box 'python3 /root/rebuild_state.py read' > "$OUT/after.json" 2> "$OUT/after.err"
same() { [ "$(state "$OUT/before.json" "$1")" = "$(state "$OUT/after.json" "$1")" ] && [ -n "$(state "$OUT/after.json" "$1")" ]; }
check "the AD domain is the domain's own name now" \
    "[ \"\$(state '$OUT/before.json' 's[\"ad_domain\"]')\" = ad.lan.test ] && [ \"\$(state '$OUT/after.json' 's[\"ad_domain\"]')\" = lan.test ]"
check "kept: the root CA" "same 's[\"root\"]'"
check "kept: the records, an alias, the text at the domain's own name, and the second zone" \
    "[ \"\$(answer nas.lan.test)\" = '10.81.0.20 ' ] && [ \"\$(answer files.lan.test)\" = 'nas.lan.test. 10.81.0.20 ' ] \
     && answer TXT lan.test | grep -q 'rebuild-proof' && [ \"\$(answer printer.extra.test)\" = '10.81.0.30 ' ]"
check "listed, not carried: the address at the domain's own name, which is the domain controller's in this mode (1.4.1.15.2)" \
    "grep -q \"left: A @ of lan.test — in same-domain mode the domain's own name answers with the domain controller\" '$OUT/carry-after.log' \
     && ! answer lan.test | grep -qw 10.81.0.21"
check "kept: the TSIG key with its secret (a certificate client's settings file is still right)" \
    "[ \"\$(t2136)\" = '4 passed, 0 failed' ]"
check "kept: the domain's password policy, in the settings and in the domain (14 characters, 24 remembered)" \
    "same 's[\"password policy\"]' && same 's[\"password policy in the domain\"]' \
     && state '$OUT/after.json' 's[\"password policy in the domain\"]' | grep -q '14 24'"
check "kept: the RADIUS client's shared secret (an access point's settings are still right)" \
    "same 's[\"radius secret\"]' && grep -q '1 RADIUS client(s) kept (ap-hall)' '$OUT/carry-before.log'"
check "kept: the person's uid number, and her e-mail address" "same 's[\"person\"][\"uidNumber\"]' && same 's[\"person\"][\"mail\"]'"
check "kept: the admin's group with its gid, and her in it" \
    "same 's[\"group\"][\"gidNumber\"]' && state '$OUT/after.json' 's[\"person\"][\"memberOf\"]' | grep -q 'CN=crew'"
check "kept: the grant on her group, as it was, and compiled here (its computed group holds her, or her group)" \
    "same 's[\"grant\"]' && state '$OUT/after.json' 's[\"grant reaches\"]' | grep -Eq 'CN=(alice|crew)'"
check "kept: the host group, and the sudo rule on it with the same people and commands" \
    "same 's[\"sudo rule\"]' && state '$OUT/after.json' 's[\"sudo rule\"][\"host_group\"]' | grep -q 'hosts-lab' \
     && grep -q 'add: sudo rule crew-restart' '$OUT/plan-after.log'"
check "kept: the address plan (the site's number, a VLAN, its subnet with its ranges, an address), and its name answers" \
    "same 's[\"plan\"]' && [ \"\$(state '$OUT/after.json' 's[\"plan\"][\"addresses\"][0][\"name\"]')\" = cam1 ] \
     && [ \"\$(answer cam1.lan.test)\" = '10.81.20.5 ' ]"
check "negative: the list made no machine account here (the old domain had lab-pc, this one has none)" \
    "[ \"\$(state '$OUT/before.json' 's[\"machines\"]')\" = \"['lab-pc']\" ] \
     && [ \"\$(state '$OUT/after.json' 's[\"machines\"]')\" = '[]' ]"
# the access row the old site kept for the cameras' VLAN (2.1.3.14): carried, not left to be set again by hand
check "kept: what the cameras' VLAN reaches (its access row: DNS and NTP allowed, SSH denied)" \
    "[ \"\$(state '$OUT/after.json' '[(r[\"dns\"], r[\"ntp\"], r[\"ssh\"]) for r in s[\"plan\"][\"rules\"]]')\" = \"[('allow', 'allow', 'deny')]\" ]"
check "kept: her password (she binds to the new directory with it)" \
    "[ \"\$(state '$OUT/after.json' 's[\"person binds with her password\"]')\" = signed-in ]"
check "kept: the hand-made client's secret, the identity provider, the realm's signing keys" \
    "[ \"\$(state '$OUT/after.json' 's[\"client secret is the known one\"]')\" = True ] \
     && [ \"\$(state '$OUT/after.json' 's[\"identity provider\"]')\" = True ] && same 's[\"signing keys\"]'"
check "the realm's directory link names the new domain alone" \
    "[ \"\$(state '$OUT/after.json' 's[\"directory link\"]')\" = \"[['DC=lan,DC=test']]\" ]"
check "negative: the password Keycloak read the old directory with opens nothing in the new one" \
    "[ \"\$(state '$OUT/before.json' 's[\"old directory password binds\"]')\" = signed-in ] \
     && [ \"\$(state '$OUT/after.json' 's[\"old directory password binds\"]')\" = refused ]"
check "she signs in through Keycloak with the password she knows, by the client's old secret" \
    "[ \"\$(state '$OUT/after.json' 's[\"token\"][0]')\" = 200 ]"
check "the token names her in the same groups, by the mapper set by hand on the client (crew among them)" \
    "same 's[\"token groups\"]' && state '$OUT/after.json' 's[\"token groups\"]' | grep -q \"'crew'\""
# covers: cli:carry-over.status +
# her Kerberos keys (1.3.7.16.3): none from a carried hash, until she signs in once at fabric's sign-in page
in_box 'python3 /root/rebuild_state.py rekey' > "$OUT/rekey.json" 2> "$OUT/rekey.err"
check "the sign-in flow's password step is fabric's own" \
    "[ \"\$(state '$OUT/rekey.json' 's[\"password step\"]')\" = \"['fabric-username-password-form']\" ]"
check "negative: before she signs in at fabric's page Kerberos gives her no ticket, and the People page marks her" \
    "[ \"\$(state '$OUT/rekey.json' '(s[\"ticket before\"], s[\"marked before\"])')\" = '(False, [True])' ]"
check "negative: a wrong password at the sign-in page is refused and changes nothing (no ticket, still marked)" \
    "[ \"\$(state '$OUT/rekey.json' '(s[\"wrong password\"][2], s[\"ticket after a wrong password\"], s[\"marked after a wrong password\"])')\" = '(False, False, [True])' ]"
check "one sign-in at fabric's page with the password she knows: signed in, a Kerberos ticket, the mark gone" \
    "[ \"\$(state '$OUT/rekey.json' '(s[\"sign-in\"][2], s[\"ticket after\"], s[\"marked after\"], s[\"pwdLastSet moved\"])')\" = '(True, True, [False], True)' ]"
check "a second sign-in sets nothing again" \
    "[ \"\$(state '$OUT/rekey.json' '(s[\"second sign-in\"][2], s[\"second sign-in set nothing\"])')\" = '(True, True)' ]"
in_box 'python3 /root/rebuild_state.py rekey-cases' > "$OUT/rekey-cases.json" 2> "$OUT/rekey-cases.err"
check "a carried person where the directory link is read-only, as at a child site: signed in, nothing set, still marked" \
    "[ \"\$(state '$OUT/rekey-cases.json' '(s[\"marked\"], s[\"link before\"], s[\"read-only: sign-in\"][2], s[\"read-only: set nothing\"], s[\"read-only: marked after\"])')\" = \"('marked', ['WRITABLE'], True, True, [True])\" ]"
check "a carried person behind a required second factor, set up at that sign-in: signed in, the keys made, the mark gone" \
    "[ \"\$(state '$OUT/rekey-cases.json' '(s[\"second factor: sign-in\"][2], s[\"second factor: set again\"], s[\"second factor: marked after\"])')\" = '(True, True, [False])' ]"
check "...and with the code of one they have; a ticket after" \
    "[ \"\$(state '$OUT/rekey-cases.json' '(s[\"marked again\"], s[\"with a code: sign-in\"][2], s[\"with a code: set again\"], s[\"with a code: marked after\"], s[\"pages\"], s[\"ticket after\"])')\" = \"('marked', True, True, [False], ['set up', 'code'], True)\" ]"
check "her password alone is refused while she has an authenticator, and accepted once it is removed" \
    "[ \"\$(state '$OUT/rekey-cases.json' '(s[\"password alone, with an authenticator\"], s[\"password alone, without\"])')\" = '(400, 200)' ]"
in_box 'fabricctl carry-over status' > "$OUT/status.log" 2>&1
check "status names every part run" \
    "for p in settings pki dns people signin machines; do grep -q \"^\$p:\" '$OUT/status.log' || exit 1; done"
in_box "fabricctl carry-over run $B --yes --key-file /root/bundle-pw" > "$OUT/carry-again.log" 2>&1
check "a second run adds nothing, and leaves the realm alone" \
    "grep -q '  dns: 0 added' '$OUT/carry-again.log' && grep -q '  people: 0 added' '$OUT/carry-again.log' \
     && ! grep -q 'the realm carried whole' '$OUT/carry-again.log'"
# covers: cli:carry-over.run -
in_box "fabricctl carry-over run $B --only signin --yes --key-file /root/bundle-pw" > "$OUT/carry-twice.log" 2>&1
check "negative: the realm named again is refused (not carried twice), nothing changed" \
    "grep -q 'not carried twice' '$OUT/carry-twice.log'"
check "kept: the site's theme, on the pages fabric serves too, and her own (1.9.8.16)" \
    "same 's[\"themes\"]' && state '$OUT/after.json' 's[\"themes\"]' | grep -q Ember \
     && state '$OUT/after.json' 's[\"themes\"]' | grep -q Harbor && state '$OUT/after.json' 's[\"themes\"][\"served\"]' | grep -qx True"
echo "--- an online backup's signin section put back on the running install: Keycloak's database and fabric's own beside it"
in_box 'fabricctl backup --key-stdin < /root/bundle-pw' > "$OUT/backup-after.log" 2>&1
B2=$(in_box 'ls -t /var/backups/fabric/*-manual.fabric.tar 2>/dev/null | head -1')
in_box 'python3 /root/rebuild_state.py retheme' > "$OUT/retheme.json" 2>&1
in_box "fabricctl restore $B2 --section signin --key-stdin --yes < /root/bundle-pw" > "$OUT/signin-back.log" 2>&1
# the restore answers once its units are started; Keycloak's container counts as healthy when its port opens, before it
# takes sign-ins. So: asked until it answers, five minutes at most, and how long it took is said
since=$SECONDS; back=1
while [ $((SECONDS - since)) -lt 300 ]; do
    in_box 'python3 /root/rebuild_state.py read' > "$OUT/back.json" 2> "$OUT/back.err" && { back=0; break; }
    sleep 5
done
in_box 'docker logs --tail 200 keycloak' > "$OUT/keycloak-back.log" 2>&1
check "after the restore Keycloak takes sign-ins again by itself ($((SECONDS - since)) s)" "[ $back = 0 ]"
check "the themes changed since are as the backup has them, in the database and on the pages, and she still signs in" \
    "grep -q Graphite '$OUT/retheme.json' && grep -q 'signin restored from' '$OUT/signin-back.log' \
     && [ \"\$(state '$OUT/back.json' 's[\"themes\"]')\" = \"\$(state '$OUT/after.json' 's[\"themes\"]')\" ] \
     && [ \"\$(state '$OUT/back.json' 's[\"token\"][0]')\" = 200 ]"
in_box 'fabricctl doctor' > "$OUT/doctor.log" 2>&1
# the console's Backups page reads this (1.3.7.16.4): the real agent's answer after a real rebuild
in_box 'curl -s --unix-socket /opt/webui/agent/agent.sock http://agent/v1/backup' > "$OUT/agent-backup.json" 2>/dev/null
python3 - "$OUT/agent-backup.json" > "$OUT/agent-carried.txt" 2>&1 <<'PY'
import json
import sys
c = json.load(open(sys.argv[1]))["carry_over"]
p = c["parts"]
print("parts:", " ".join(x["part"] for x in p))
print("error:", c["error"] or "none")
# the record is each part's last run, and the run before this check is the second: it carried nothing more
print("counts:", all(isinstance(x["did"], int) and x["did"] >= 0 for x in p))
print("something left and listed:", any(x["listed"] for x in p))
print("host paths:", any(s in json.dumps(c) for s in ("/root/", "/var/")))
PY
check "the agent tells the console what was carried: every part in order, what each left, and no host path" \
    "grep -qx 'parts: settings pki dns plan people signin machines' '$OUT/agent-carried.txt' && grep -qx 'error: none' '$OUT/agent-carried.txt' \
     && grep -qx 'counts: True' '$OUT/agent-carried.txt' && grep -qx 'something left and listed: True' '$OUT/agent-carried.txt' \
     && grep -qx 'host paths: False' '$OUT/agent-carried.txt'"
check "doctor passes after the rebuild" "! grep -q '✗' '$OUT/doctor.log' && grep -q '✓' '$OUT/doctor.log'"
grep '✗' "$OUT/doctor.log" 2>/dev/null | sed 's/^/    doctor: /'

echo
echo "$PASS passed, $FAIL failed"
exit $((FAIL > 0))
