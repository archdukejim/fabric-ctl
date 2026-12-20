#!/bin/bash
# -----------------------------------------------------------------------
# Two complete fabrics that are not federated, each linking a zone of the other (decision 2.1.4.19, design 1.4.1.14): what
# tests/zones/links.py proves on BIND servers alone, on whole installs. Names through the link from a machine that runs
# no fabric, the Windows domain's too; BIND's own referral; doctor on both; the refusals; the other fabric stopped and
# started; the host restarted; the links removed.
# Both must be set up already and reach each other on the LAN. The links and the record it makes are removed at the end.
# From Git Bash on gaming-23, or any machine with the lab key:
#
#   A=10.88.0.11 B=10.88.0.12 CLIENT=10.88.0.2 A_ZONE=pitest.home.arpa B_ZONE=lab.pitest.home.arpa tests/lab/linked_zones.sh
#   (REBOOT=0: A is not restarted)
# -----------------------------------------------------------------------
set -uo pipefail
: "${A:?the linking fabric}" "${B:?the linked fabric}" "${CLIENT:?a machine with dig and no fabric}" "${A_ZONE:?}" \
  "${B_ZONE:?a zone under A_ZONE}"
for ip in "$A" "$B" "$CLIENT"; do
    case "$ip" in 10.88.0.*) ;; *) echo "refused: $ip is not a lab address (10.88.0.0/24, manual 3.1.5.1)" >&2; exit 2 ;; esac
done
OUT="${FABRIC_TEST_OUT:-/tmp/fabric-tests}/linked"; mkdir -p "$OUT"
SSH=(ssh -i "${KEY:-$HOME/.ssh/g23_lab}" -o "UserKnownHostsFile=${KNOWN_HOSTS:-$HOME/fabric-lab/known_hosts}" -o BatchMode=yes
     -o ConnectTimeout=10 -o ServerAliveInterval=15)
PASS=0; FAIL=0
check() { if (set +o pipefail; eval "$2"); then echo "PASS $1"; PASS=$((PASS+1)); else echo "FAIL $1"; FAIL=$((FAIL+1)); fi; }
on() { "${SSH[@]}" "labadmin@$1" "sudo bash -c $(printf '%q' "$2")"; }
ask() { on "$CLIENT" "dig @$1 +time=3 +tries=2 +short $2 ${3:-A}"; }              # the answer a client gets
# 15 s: while a linked server is down, the resolver gives up on it, and answers SERVFAIL, after 10
rcode() { on "$CLIENT" "dig @$1 +time=15 +tries=1 $2" | sed -n 's/.*status: \([A-Z]*\).*/\1/p'; }
until_ok() { local i; for i in $(seq "$1"); do eval "$2" && return 0; sleep 5; done; return 1; }
doctor() { on "$1" 'fabricctl doctor; echo "exit=$?"' > "$OUT/doctor-$2.log" 2>&1; }
records() {   # host, python with `zone`, the key of that fabric's own zone: a record changed, not yet applied
    on "$1" "cd /opt/fabric/lib && python3 -c \"
import yaml
from fabriclib.dns.add_record import add_record
from fabriclib.dns.remove_record import remove_record
v = yaml.safe_load(open('/opt/fabric/config/vars.yaml'))
zone = next(iter(v.get('dns') or {v['domain']: None}))
$2
\""
}

echo "--- before: no link, a record on the other fabric"
for ip in "$A" "$B"; do
    if ! on "$ip" 'fabricctl zone-link list' | grep -qx 'no linked zones'; then
        echo "FAIL $ip has linked zones, or does not answer: remove them (fabricctl zone-link remove <zone>); nothing was tested"; exit 1
    fi
done
{ records "$B" "add_record('test', zone, 'A', {'name': 'linked-test', 'ip': '192.0.2.77'})" && on "$B" 'fabricctl --apply'; } > "$OUT/record-add.log" 2>&1
check "the linked fabric answers its own record" "[ \"\$(ask $B linked-test.$B_ZONE)\" = 192.0.2.77 ]"
check "the linking one does not know it (asked now, so its absence is in the cache)" "[ \"\$(rcode $A linked-test.$B_ZONE)\" = NXDOMAIN ]"

echo "--- refusals, each changing nothing"
refused() {   # name, host, arguments, the reason expected
    on "$2" "fabricctl zone-link add $3; echo exit=\$?" > "$OUT/refused.log" 2>&1
    check "refused: $1" "grep -q 'exit=1' '$OUT/refused.log' && grep -qiE '$4' '$OUT/refused.log' && on $2 'fabricctl zone-link list' | grep -qx 'no linked zones'"
}
refused "its own domain" "$A" "$A_ZONE $B" "own domain|a zone of this fabric"
refused "a zone above its own domain" "$B" "$A_ZONE $A" "above"
refused "its own address as the server" "$A" "$B_ZONE $A" "own address"

echo "--- linked, each way"
on "$A" "fabricctl zone-link add $B_ZONE $B; echo exit=\$?" > "$OUT/add-a.log" 2>&1
check "A links $B_ZONE: applied, with no warning" "grep -q 'exit=0' '$OUT/add-a.log' && grep -qx applied '$OUT/add-a.log' && ! grep -q warning '$OUT/add-a.log'"
on "$B" "fabricctl zone-link add ad.$A_ZONE $A; echo exit=\$?" > "$OUT/add-b.log" 2>&1
check "B links A's Windows domain, ad.$A_ZONE: applied, with no warning" "grep -q 'exit=0' '$OUT/add-b.log' && ! grep -q warning '$OUT/add-b.log'"
links_work() {   # after what
    check "$1: a client of A gets B's record" "[ \"\$(ask $A linked-test.$B_ZONE)\" = 192.0.2.77 ]"
    check "$1: …B's own address, and its domain controller's service record" \
        "ask $A ns.$B_ZONE | grep -qx $B && ask $A _ldap._tcp.ad.$B_ZONE SRV | grep -qi 'ad.$B_ZONE'"
    check "$1: a client of B gets A's domain controller" "ask $B _ldap._tcp.ad.$A_ZONE SRV | grep -qi 'ad.$A_ZONE'"
    check "$1: A's own names and the internet's still answer" "ask $A ns.$A_ZONE | grep -qx $A && ask $A ubuntu.com | grep -qE '^[0-9.]+\$'"
}
links_work "linked"
check "a name B does not have does not exist for A's clients either" "[ \"\$(rcode $A no-such-name.$B_ZONE)\" = NXDOMAIN ]"
check "BIND asked directly refers to B, with its address" \
    "on $CLIENT 'dig @$A -p 5053 +norec linked-test.$B_ZONE' > '$OUT/referral.log' && grep -qE '^$B_ZONE\..*NS' '$OUT/referral.log' && grep -qE '^ns\.$B_ZONE\..*A.*$B' '$OUT/referral.log'"
records "$A" "add_record('test', zone, 'A', {'name': 'x.${B_ZONE%."$A_ZONE"}', 'ip': '192.0.2.78'})" > "$OUT/hidden-record.log" 2>&1
echo "exit=$?" >> "$OUT/hidden-record.log"
check "a record of A's under the link is refused, naming the link" "grep -q 'exit=1' '$OUT/hidden-record.log' && grep -q '$B_ZONE' '$OUT/hidden-record.log' && grep -qi 'link' '$OUT/hidden-record.log'"
doctor "$A" a; doctor "$B" b
healthy() { grep -q '✓' "$1" && grep -qx 'exit=0' "$1" && ! grep -qE '✗|linked zone' "$1"; }   # doctor speaks of a link only when it fails
check "doctor passes on both, with no word against a link" "healthy '$OUT/doctor-a.log' && healthy '$OUT/doctor-b.log'"

echo "--- the other fabric stopped"
on "$B" 'fabricctl stop' > "$OUT/stop.log" 2>&1
doctor "$A" a-down
check "doctor on A says B does not answer, naming the zone" "grep -q 'linked zone $B_ZONE: no answer from $B' '$OUT/doctor-a-down.log' && ! grep -q '✗' '$OUT/doctor-a-down.log'"
check "A's own names still answer" "ask $A ns.$A_ZONE | grep -qx $A"
check "a name of B's not asked before fails, and is not called nonexistent" "[ \"\$(rcode $A asked-while-down.$B_ZONE)\" = SERVFAIL ]"
on "$B" 'fabricctl start' > "$OUT/start.log" 2>&1
check "B started again: its names are back within a minute" "until_ok 12 '[ \"\$(ask $A linked-test.$B_ZONE)\" = 192.0.2.77 ]'"
until_ok 24 "doctor $A a-again; healthy '$OUT/doctor-a-again.log'"
check "…and doctor on A passes, the warning gone" "healthy '$OUT/doctor-a-again.log'"

if [ "${REBOOT:-1}" = 1 ]; then
    echo "--- A restarted"
    BOOT=$(on "$A" 'cat /proc/sys/kernel/random/boot_id'); on "$A" 'systemctl reboot' >/dev/null 2>&1
    until_ok 60 "NOW=\$(on $A 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null); [ -n \"\$NOW\" ] && [ \"\$NOW\" != '$BOOT' ]"
    until_ok 60 "doctor $A a-boot; healthy '$OUT/doctor-a-boot.log'"
    check "after the restart doctor passes on A" "healthy '$OUT/doctor-a-boot.log'"
    check "…and no unit failed" "[ -z \"\$(on $A 'systemctl list-units --failed --no-legend --plain' | tee '$OUT/failed-units.log')\" ]"
    links_work "after the restart"
fi

echo "--- the links removed"
on "$A" "fabricctl zone-link remove $B_ZONE" > "$OUT/remove-a.log" 2>&1
on "$B" "fabricctl zone-link remove ad.$A_ZONE" > "$OUT/remove-b.log" 2>&1
check "both removed and applied; the names are gone from A at once" \
    "grep -qx applied '$OUT/remove-a.log' && grep -qx applied '$OUT/remove-b.log' && [ \"\$(rcode $A linked-test.$B_ZONE)\" = NXDOMAIN ]"
check "…and B still answers them itself" "[ \"\$(ask $B linked-test.$B_ZONE)\" = 192.0.2.77 ]"
{ records "$B" "names = [r['name'] for r in v['dns'][zone]['A']]
remove_record('test', zone, 'A', names.index('linked-test'), 'linked-test')" && on "$B" 'fabricctl --apply'; } > "$OUT/record-remove.log" 2>&1
check "the test's record removed from B" "[ \"\$(rcode $B linked-test.$B_ZONE)\" = NXDOMAIN ]"
echo; echo "$PASS passed, $FAIL failed   (logs: $OUT)"
exit $((FAIL > 0))
