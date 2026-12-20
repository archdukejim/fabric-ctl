#!/bin/bash
# S0 spike Q18: a trust between two domains under a shared root that is no domain (manual 2.1.6.123.8, shape B):
# lan.root.test (LAN) and lab.root.test (LAB), each a forest of its own with its BIND. The lab trusts the LAN's
# people, not the reverse (2.1.9.30, open point 3). What crosses the trust: Kerberos, SMB, a LAN person in a LAB
# group, a LAB Linux member through SSSD; then the trust removed. A Windows machine, Group Policy and PEAP across the
# trust follow once this part has run. Separate containers (s0-lan, s0-lab); needs only the images.
#   sudo bash spikes/samba/q18.sh        (DIRECTION=both for a two-way trust; KEEP=1 stops before the removal)
. "$(dirname "$0")/common.sh"
T=$W/trust; LAN_IP=10.97.0.110; LAB_IP=10.97.0.120
DIRECTION=${DIRECTION:-outgoing}   # as the lab sees it: outgoing (the lab trusts the LAN) or both
C=(-s /data/etc/smb.conf)
echo "--- Q18"
build_images && docker build -q -t s0/client "$HERE/client" >/dev/null && echo "images built"
docker rm -f s0-lan s0-lan-bind s0-lab s0-lab-bind s0-lablinux >/dev/null 2>&1; sudo rm -rf "${T:?}"; mkdir -p "$T"
docker network inspect s0net >/dev/null 2>&1 || docker network create --subnet 10.97.0.0/24 s0net >/dev/null

# Purpose: one domain of the pair: a DC provisioned fresh, and its BIND forwarding the other domain's zone.
# Inputs:  $1 — lan or lab; $2 — its address; $3 — the other's name; $4 — the other's address.
# Returns: when samba and BIND have started. Fails: never; the checks below say what broke.
# Feeds:   this script.
start_domain() {
    local n=$1 ip=$2 other=$3 other_ip=$4 d=$T/$1
    mkdir -p "$d"; new_password "$d/admin_password"
    docker run -d --name "s0-$n" --hostname "dc1.$n.root.test" --network s0net --ip "$ip" --dns "$ip" \
        --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add SETUID --cap-add SETGID \
        --security-opt no-new-privileges:true --read-only --tmpfs /run:size=16m --tmpfs /tmp:size=64m \
        --tmpfs /var/log/samba:size=16m --memory 512m -e REALM="${n^^}.ROOT.TEST" -e DOMAIN="${n^^}" -e HOST_IP="$ip" \
        -v "$d/data:/data" -v "$d/admin_password:/run/secrets/admin_password:ro" s0/dc >/dev/null
    for _ in $(seq 1 60); do docker logs "s0-$n" 2>&1 | grep -q "Starting process" && break; sleep 2; done; sleep 10
    sed -e "s/@OTHER@/$other.root.test/" -e "s/@OTHER_IP@/$other_ip/" "$HERE/bind-trust/named.conf" > "$d/named.conf"
    docker run -d --name "s0-$n-bind" --network "container:s0-$n" --cap-drop ALL \
        --security-opt no-new-privileges:true --read-only --tmpfs /tmp:size=16m \
        --tmpfs /var/tmp:size=16m,uid=600,gid=600 --tmpfs /run/named:size=8m,uid=600,gid=600 \
        --tmpfs /var/cache/bind:size=16m,uid=600,gid=600 --memory 128m -v "$d/data/bind-dns:/data/bind-dns" \
        -v "$d/data/etc/smb.conf:/etc/samba/smb.conf:ro" -v "$d/named.conf:/etc/bind/named.conf:ro" s0/bind >/dev/null
    sleep 8
}
start_domain lan "$LAN_IP" lab "$LAB_IP"; start_domain lab "$LAB_IP" lan "$LAN_IP"
lan() { docker exec s0-lan "$@"; }; lab() { docker exec s0-lab "$@"; }
dig1() { docker run --rm --network s0net --entrypoint dig s0/dc +short "$@"; }
dig1 @"$LAB_IP" SRV _ldap._tcp.lan.root.test | grep -q dc1.lan.root.test \
    && dig1 @"$LAN_IP" SRV _ldap._tcp.lab.root.test | grep -q dc1.lab.root.test \
    && echo "PASS each domain's BIND answers the other's names (a forwarded zone each way)" || echo "FAIL names across"

# people: alice of the LAN, bob of the lab
setpw() {  # container user password-file
    docker exec -i "$1" sh -c "umask 077; cat > /tmp/pw" < "$3"
    docker exec "$1" python3 /usr/local/bin/setpass.py /data/etc/smb.conf "$2" /tmp/pw >/dev/null 2>&1
    docker exec "$1" rm -f /tmp/pw
}
lan samba-tool user create alice --random-password "${C[@]}" >/dev/null 2>&1
lab samba-tool user create bob --random-password "${C[@]}" >/dev/null 2>&1
new_password "$T/alice"; setpw s0-lan alice "$T/alice"; new_password "$T/bob"; setpw s0-lab bob "$T/bob"

echo "--- Q18.1 the trust, made on the lab's DC: $DIRECTION"
# made on the lab's DC: outgoing there, with the LAN administrator's password on stdin for the LAN's side
docker exec -i s0-lab samba-tool domain trust create lan.root.test --type=forest --direction="$DIRECTION" \
    --create-location=both -U Administrator@LAN.ROOT.TEST "${C[@]}" < "$T/lan/admin_password" > "$T/create.log" 2>&1 \
    && echo "PASS samba-tool domain trust create ended without an error" \
    || echo "NOTE samba-tool domain trust create ended with: $(grep -m1 ERROR "$T/create.log" | sed 's/.*ERROR: //')"
lab samba-tool domain trust list "${C[@]}" 2>&1 | grep -q "Name\[lan.root.test\]" \
    && lan samba-tool domain trust list "${C[@]}" 2>&1 | grep -q "Name\[lab.root.test\]" \
    && echo "PASS the trust is there on both sides" || echo "FAIL the trust is missing on a side"
echo "NOTE the lab lists: $(lab samba-tool domain trust list "${C[@]}" 2>&1 | tr '\n' ' ')"
echo "NOTE the LAN lists: $(lan samba-tool domain trust list "${C[@]}" 2>&1 | tr '\n' ' ')"
docker exec -i s0-lab samba-tool domain trust validate lan.root.test -U Administrator@LAN.ROOT.TEST "${C[@]}" \
    < "$T/lan/admin_password" > "$T/validate.log" 2>&1 \
    && echo "PASS the trust validates from the lab, both ways" \
    || echo "NOTE validating: $(grep -E "^(OK|ERROR)" "$T/validate.log" | sed 's/ DC\[.*//' | tr '\n' ' ')"

echo "--- Q18.2 what crosses it"
krb() {  # realm -> a krb5.conf for a machine of that domain
    printf '[libdefaults]\n default_realm = %s\n dns_lookup_kdc = true\n dns_lookup_realm = true\n rdns = false\n' \
        "$1" > "$T/krb5-$1.conf"; echo "$T/krb5-$1.conf"
}
across() {  # person realm own-dns target-host password-file -> 0 when a Kerberos ticket opens the target's share
    docker run --rm -i --network s0net --dns "$3" -v "$(krb "$2"):/etc/krb5.conf:ro" --entrypoint sh s0/dc -c \
        "kinit $1@$2 >/dev/null 2>&1 && smbclient //$4/netlogon --use-kerberos=required --use-krb5-ccache=/tmp/krb5cc_0 -c ls >/dev/null 2>&1" < "$5"
}
across alice LAN.ROOT.TEST "$LAN_IP" dc1.lan.root.test "$T/alice" || echo "FAIL alice cannot even reach her own domain"
across alice LAN.ROOT.TEST "$LAN_IP" dc1.lab.root.test "$T/alice" \
    && echo "PASS a LAN person opens a lab share with her own Kerberos ticket" || echo "FAIL alice at the lab (Kerberos)"
across bob LAB.ROOT.TEST "$LAB_IP" dc1.lan.root.test "$T/bob" \
    && echo "FAIL a lab person opened a LAN share: the trust does not hold its direction" \
    || echo "PASS a lab person is refused at the LAN: the one-way trust holds"
(umask 077; printf 'username=alice\npassword=%s\ndomain=LAN\n' "$(cat "$T/alice")" > "$T/alice.auth")
docker run --rm --network s0net --dns "$LAB_IP" -v "$T/alice.auth:/auth:ro" --entrypoint smbclient s0/dc \
    //"$LAB_IP"/netlogon -A /auth -c ls >/dev/null 2>&1 \
    && echo "PASS LAN\\alice signs in at the lab by password (NTLM, passed to the LAN's DC)" \
    || echo "NOTE LAN\\alice by password (NTLM) is refused at the lab"
# a LAN person in a lab group, as a grant or a Group Policy filter would need
sid=$(lan ldbsearch -H /data/private/sam.ldb "(sAMAccountName=alice)" objectSid 2>/dev/null | sed -n 's/^objectSid: //p')
lab samba-tool group add lab-guests "${C[@]}" >/dev/null 2>&1
lab samba-tool group addmembers lab-guests "$sid" "${C[@]}" > "$T/member.log" 2>&1 \
    && echo "PASS a LAN person is a member of a lab group (by her SID: $sid)" \
    || echo "NOTE a LAN person cannot be put in a lab group: $(tail -1 "$T/member.log")"
lab wbinfo --name-to-sid 'LAN\alice' >/dev/null 2>&1 && echo "PASS the lab's winbind resolves LAN\\alice" \
    || echo "NOTE the lab's winbind does not resolve LAN\\alice"

echo "--- Q18.3 a lab Linux machine (SSSD)"
lan samba-tool user addunixattrs alice 20101 --gid-number=20000 --unix-home=/home/alice --login-shell=/bin/bash \
    "${C[@]}" >/dev/null 2>&1
docker run -d --name s0-lablinux --hostname linux1.lab.root.test --network s0net --ip 10.97.0.121 --dns "$LAB_IP" \
    s0/client sleep infinity >/dev/null
lx() { docker exec s0-lablinux "$@"; }
docker cp "$(krb LAB.ROOT.TEST)" s0-lablinux:/etc/krb5.conf >/dev/null
docker exec -i s0-lablinux adcli join --domain=lab.root.test --login-user=Administrator --stdin-password \
    < "$T/lab/admin_password" >/dev/null 2>"$T/adcli.log" || { echo "FAIL join"; tail -5 "$T/adcli.log"; }
docker exec -i s0-lablinux sh -c "umask 077; cat > /etc/sssd/sssd.conf" <<'CONF'
[sssd]
domains = lab.root.test, lan.root.test
services = nss, pam
[domain/lab.root.test]
id_provider = ad
access_provider = permit
ldap_id_mapping = false
fallback_homedir = /home/%u
[domain/lan.root.test]
id_provider = ad
ad_domain = lan.root.test
krb5_realm = LAN.ROOT.TEST
ad_server = dc1.lan.root.test
ldap_sasl_authid = LINUX1$@LAB.ROOT.TEST
ad_enable_gc = false
dyndns_update = false
access_provider = permit
ldap_id_mapping = false
use_fully_qualified_names = true
fallback_homedir = /home/%u
CONF
# SSSD finds by itself only the domains of its own forest (its search leaves out forest trusts: seen in its log on
# the first run), so the LAN is named as a second domain, read with the machine's own lab account
lx sh -c 'sssd -i --logger=stderr > /var/log/sssd.out 2>&1 &'; sleep 20
lx getent passwd alice@lan.root.test | grep -q ":20101:" \
    && echo "PASS the lab machine knows alice@lan.root.test, with the LAN's own ids" \
    || echo "NOTE the lab machine does not know alice@lan.root.test"
if docker exec -u nobody s0-lablinux true 2>/dev/null && lx getent passwd alice@lan.root.test >/dev/null; then
    docker exec -i -u nobody s0-lablinux su alice@lan.root.test -c id < "$T/alice" 2>/dev/null | grep -q "uid=20101" \
        && echo "PASS alice signs in at the lab machine by password (PAM and SSSD)" \
        || echo "NOTE alice is known at the lab machine, but her password sign-in fails"
fi
docker exec -i s0-lablinux sh -c "kinit alice@LAN.ROOT.TEST >/dev/null 2>&1 && kvno host/linux1.lab.root.test@LAB.ROOT.TEST" \
    < "$T/alice" >/dev/null 2>&1 && echo "PASS alice gets a ticket for the lab machine itself (what SSH and log-on use)" \
    || echo "NOTE alice gets no ticket for the lab machine"

[ -n "${KEEP:-}" ] && { echo "kept: s0-lan, s0-lab, s0-lablinux and the trust"; exit 0; }
echo "--- Q18.4 the trust removed"
docker exec -i s0-lab samba-tool domain trust delete lan.root.test --delete-location=both \
    -U Administrator@LAN.ROOT.TEST "${C[@]}" < "$T/lan/admin_password" > "$T/delete.log" 2>&1 \
    && echo "PASS samba-tool removed the trust on both sides" || { echo "FAIL trust delete"; tail -8 "$T/delete.log"; }
across alice LAN.ROOT.TEST "$LAN_IP" dc1.lab.root.test "$T/alice" \
    && echo "FAIL alice still opens a lab share after the trust is gone" \
    || echo "PASS with the trust gone, alice is refused at the lab"
docker rm -f s0-lan s0-lan-bind s0-lab s0-lab-bind s0-lablinux >/dev/null 2>&1
