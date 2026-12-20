#!/bin/bash
# S0 spike Q17: a sign-in suffix (manual 2.1.6.123.6). The AD domain stays ad.lan.test; people get the suffix
# lan.test (as j-j.family above ad.j-j.family) and sign in as alice@lan.test: Kerberos, SMB, a Linux member through
# SSSD, Keycloak and PEAP, with the short name still working. Step 2 (a Windows machine) is the owner's check.
# A fresh domain each run; builds every image it needs.   sudo bash spikes/samba/q17.sh
. "$(dirname "$0")/common.sh"
SUFFIX=lan.test; LONG=alice@$SUFFIX
KC_IMAGE=keycloak/keycloak:26.7.4@sha256:82a77884f3af238beab1e7afd63b5f530e1b5c0590bd7aa60b40a40463e29b2c
CURL=curlimages/curl:8.11.1@sha256:c1fe1679c34d9784c1b0d1e5f62ac0a79fca01fb6377cdd33e90473c6f9f9a69
C=(-s /data/etc/smb.conf)
dx() { docker exec s0-dc "$@"; }
setpw() {  # user password-file
    docker exec -i s0-dc sh -c "umask 077; cat > /tmp/pw" < "$2"
    dx python3 /usr/local/bin/setpass.py /data/etc/smb.conf "$1" /tmp/pw >/dev/null 2>&1; dx rm -f /tmp/pw
}
upn_of() { dx ldbsearch -H /data/private/sam.ldb "(sAMAccountName=$1)" userPrincipalName 2>/dev/null \
    | sed -n 's/^userPrincipalName: //p'; }
upn_pass() { docker exec -i s0-dc python3 - /data/etc/smb.conf "$SUFFIX" < "$HERE/upn-pass.py" 2>&1; }
clean_all; mkdir -p "$W/secrets"
build_images && docker build -q -t s0/radius "$HERE/radius" >/dev/null \
    && docker build -q -t s0/client "$HERE/client" >/dev/null && echo "images built"
start_dc; CAPS="SETGID SETUID" start_dc; start_bind
sudo chgrp 610 "$W/data/state/winbindd_privileged" && sudo chmod 0750 "$W/data/state/winbindd_privileged"

echo "--- Q17.1 the suffix, and the pass over people who exist (steps 1 and 6)"
dx samba-tool user create alice --random-password --given-name=Alice --surname=Lee --mail-address=alice@mail.test "${C[@]}" >/dev/null 2>&1
dx samba-tool user create bob --random-password "${C[@]}" >/dev/null 2>&1
new_password "$W/secrets/alice"; setpw alice "$W/secrets/alice"
echo "NOTE Samba gave alice the name: $(upn_of alice)"
printf 'dn: %s\nchangetype: modify\nreplace: userPrincipalName\nuserPrincipalName: robert@hand.test\n' \
    "CN=bob,CN=Users,$B" | docker exec -i s0-dc sh -c "cat > /tmp/bob.ldif"
dx ldbmodify -H /data/private/sam.ldb /tmp/bob.ldif >/dev/null 2>&1
printf 'dn: CN=Partitions,CN=Configuration,%s\nchangetype: modify\nadd: uPNSuffixes\nuPNSuffixes: %s\n' "$B" "$SUFFIX" \
    | docker exec -i s0-dc sh -c "cat > /tmp/suffix.ldif"
dx ldbmodify -H /data/private/sam.ldb /tmp/suffix.ldif 2>&1 | grep -q "Modified 1" \
    && echo "PASS the suffix $SUFFIX is in the directory's list (uPNSuffixes)" || echo "FAIL adding the suffix"
n=$(upn_pass); [ "$(upn_of alice)" = "$LONG" ] && echo "PASS the pass gave alice $LONG (changed: $n)" \
    || echo "FAIL the pass: alice is $(upn_of alice) ($n)"
[ "$(upn_of bob)" = robert@hand.test ] && echo "PASS a name set by hand is left alone (bob: robert@hand.test)" \
    || echo "FAIL bob's hand-set name changed: $(upn_of bob)"
n=$(upn_pass); [ "$n" = 0 ] && echo "PASS a second run changes nothing" || echo "FAIL the second run changed: $n"

echo "--- Q17.2 Kerberos and SMB with the long name (step 1)"
printf '[libdefaults]\n default_realm = %s\n dns_lookup_kdc = true\n rdns = false\n' "$REALM" > "$W/krb5.conf"
kinit_as() {  # kinit's arguments -> 0 when a ticket was given (alice's password on stdin)
    client -i -v "$W/krb5.conf:/etc/krb5.conf:ro" -- sh -c "kinit $* >/dev/null 2>&1 && klist | grep -q krbtgt/" \
        < "$W/secrets/alice"
}
kinit_as -E "$LONG" && echo "PASS kinit -E $LONG (an enterprise name, found by userPrincipalName)" \
    || echo "FAIL kinit -E $LONG"
kinit_as "$LONG" && echo "NOTE plain kinit $LONG works too" \
    || echo "NOTE plain kinit $LONG fails: without -E the suffix is read as a realm"
kinit_as "alice@$REALM" && echo "PASS the short name with the realm keeps working (alice@$REALM)" \
    || echo "FAIL kinit alice@$REALM"
(umask 077; printf 'username=%s\npassword=%s\n' "$LONG" "$(cat "$W/secrets/alice")" > "$W/long.auth")
client -v "$W/long.auth:/auth:ro" -- smbclient //"$DC_IP"/netlogon -A /auth -c ls >/dev/null 2>&1 \
    && echo "PASS SMB sign-in as $LONG" || echo "FAIL SMB sign-in as $LONG"

echo "--- Q17.3 a joined Linux machine (step 3)"
for part in attributes classes; do
    python3 "$HERE/ad-schema.py" "$B" sudo "$part" | docker exec -i s0-dc sh -c "cat > /tmp/sudo-$part.ldif"
    dx ldbmodify -H /data/private/sam.ldb --option="dsdb:schema update allowed=true" "/tmp/sudo-$part.ldif" 2>&1 \
        | grep -qE "successfully|already exists" || echo "FAIL sudo schema $part"
done
dx samba-tool group add linux-admins --nis-domain=lan --gid-number=20000 "${C[@]}" >/dev/null 2>&1
dx samba-tool user addunixattrs alice 20101 --gid-number=20000 --unix-home=/home/alice --login-shell=/bin/bash \
    "${C[@]}" >/dev/null 2>&1
dx samba-tool group addmembers linux-admins alice "${C[@]}" >/dev/null 2>&1
printf 'dn: OU=sudoers,%s\nobjectClass: organizationalUnit\n\ndn: CN=linux-admins-all,OU=sudoers,%s\nobjectClass: sudoRole\nsudoUser: %%linux-admins\nsudoHost: ALL\nsudoCommand: ALL\n' \
    "$B" "$B" | docker exec -i s0-dc sh -c "cat > /tmp/sudo.ldif"
dx ldbadd -H /data/private/sam.ldb /tmp/sudo.ldif >/dev/null 2>&1
docker rm -f s0-linux >/dev/null 2>&1
docker run -d --name s0-linux --hostname linux1.ad.lan.test --network s0net --ip 10.97.0.90 --dns "$DC_IP" \
    s0/client sleep infinity >/dev/null
lx() { docker exec s0-linux "$@"; }
docker cp "$W/krb5.conf" s0-linux:/etc/krb5.conf >/dev/null
docker exec -i s0-linux adcli join --domain=ad.lan.test --login-user=Administrator --stdin-password \
    < "$W/secrets/admin_password" >/dev/null 2>"$W/adcli.log" || { echo "FAIL join"; tail -5 "$W/adcli.log"; }
# fabric's sssd.conf as a joined machine has it (short names)
docker exec -i s0-linux sh -c "umask 077; cat > /etc/sssd/sssd.conf" <<'CONF'
[sssd]
domains = ad.lan.test
services = nss, pam, sudo
[domain/ad.lan.test]
id_provider = ad
access_provider = simple
simple_allow_groups = linux-admins
sudo_provider = ad
ldap_id_mapping = false
use_fully_qualified_names = false
fallback_homedir = /home/%u
CONF
lx sh -c 'sssd -i --logger=stderr > /var/log/sssd.out 2>&1 &'; sleep 8
lx getent passwd alice | grep -q ":20101:20000:" && echo "PASS the short name still resolves (alice)" \
    || echo "FAIL short name: $(lx getent passwd alice)"
lx getent passwd "$LONG" | grep -q ":20101:20000:" && echo "PASS the long name resolves to the same person ($LONG)" \
    || echo "FAIL long name lookup: $(lx getent passwd "$LONG" 2>&1)"
lx sssctl user-checks "$LONG" -a acct 2>&1 | grep -q "pam_acct_mgmt: Success" \
    && echo "PASS $LONG may log in (access by group)" || echo "FAIL access for $LONG"
if lx sh -c 'grep -q pam_sss /etc/pam.d/common-auth'; then
    docker exec -i -u nobody s0-linux su "$LONG" -c id < "$W/secrets/alice" 2>/dev/null | grep -q "uid=20101" \
        && echo "PASS a password sign-in as $LONG through PAM and SSSD" || echo "FAIL password sign-in as $LONG (su)"
    docker exec -i -u nobody s0-linux su alice -c id < "$W/secrets/alice" 2>/dev/null | grep -q "uid=20101" \
        && echo "PASS a password sign-in by the short name still works" || echo "FAIL password sign-in as alice (su)"
else
    echo "NOTE the client image has no pam_sss: the password sign-in through PAM was not run"
fi
lx sudo -l -U "$LONG" 2>&1 | grep -qE '\((root|ALL)\) ALL' && echo "PASS sudo's rule applies to $LONG" \
    || echo "FAIL sudo for $LONG: $(lx sudo -l -U "$LONG" 2>&1 | tail -2)"

echo "--- Q17.4 Keycloak (step 4)"
new_password "$W/secrets/kc_admin"
sudo cp "$W/data/private/tls/ca.pem" "$W/dc-ca.pem"; sudo chmod 644 "$W/dc-ca.pem"
docker rm -f s0-kc >/dev/null 2>&1
docker run -d --name s0-kc --network s0net --ip 10.97.0.60 --add-host dc1.ad.lan.test:"$DC_IP" --memory 1200m \
    --cap-drop ALL --security-opt no-new-privileges:true \
    -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD="$(cat "$W/secrets/kc_admin")" \
    -e KC_TRUSTSTORE_PATHS=/dc-ca.pem -v "$W/dc-ca.pem:/dc-ca.pem:ro" "$KC_IMAGE" start-dev >/dev/null
for _ in $(seq 1 90); do docker logs s0-kc 2>&1 | grep -q "Listening on" && break; sleep 2; done
kc() { docker exec -e KC_CLI_PASSWORD="$(cat "$W/secrets/kc_admin")" s0-kc /opt/keycloak/bin/kcadm.sh "$@"; }
kc config credentials --server http://localhost:8080 --realm master --user admin >/dev/null 2>&1
kc create realms -r master -s realm=spike -s enabled=true >/dev/null 2>&1
kc create clients -r spike -s clientId=probe -s publicClient=true -s directAccessGrantsEnabled=true >/dev/null 2>&1
(umask 077; cat > "$W/ldap.json" <<JSON
{"name": "ad", "providerId": "ldap", "providerType": "org.keycloak.storage.UserStorageProvider",
 "config": {"vendor": ["ad"], "editMode": ["WRITABLE"], "enabled": ["true"],
  "connectionUrl": ["ldaps://dc1.ad.lan.test:636"], "usersDn": ["CN=Users,$B"],
  "bindDn": ["CN=Administrator,CN=Users,$B"], "bindCredential": ["$(cat "$W/secrets/admin_password")"],
  "usernameLDAPAttribute": ["sAMAccountName"], "rdnLDAPAttribute": ["cn"], "uuidLDAPAttribute": ["objectGUID"],
  "userObjectClasses": ["person, organizationalPerson, user"], "searchScope": ["2"],
  "authType": ["simple"], "useTruststoreSpi": ["always"], "pagination": ["true"]}}
JSON
)
docker exec -i s0-kc sh -c "cat > /tmp/ldap.json" < "$W/ldap.json"
kc create components -r spike -f /tmp/ldap.json >/dev/null 2>&1 || echo "FAIL AD provider"
docker exec s0-kc rm -f /tmp/ldap.json
token() {  # user -> HTTP status of a password grant with alice's password
    docker run --rm --network s0net --user 0 -v "$W/secrets/alice:/pw:ro" --entrypoint sh "$CURL" -c \
        "curl -s -o /dev/null -w '%{http_code}' http://10.97.0.60:8080/realms/spike/protocol/openid-connect/token \
         -d grant_type=password -d client_id=probe --data-urlencode username=$1 --data-urlencode password@/pw"
}
[ "$(token alice)" = 200 ] && echo "PASS the short name signs in through Keycloak" || echo "FAIL alice through Keycloak"
r=$(token "$LONG"); [ "$r" = 200 ] && echo "NOTE Keycloak accepts $LONG as it is set up today" \
    || echo "NOTE Keycloak refuses $LONG as it is set up today (HTTP $r)"
# the smallest change tried: the provider's e-mail mapper reads userPrincipalName, so signing in "with e-mail" finds it
mapper=$(kc get components -r spike -q name=email --fields id 2>/dev/null | sed -n 's/.*"id" : "\(.*\)".*/\1/p')
kc update "components/$mapper" -r spike -s 'config."ldap.attribute"=["userPrincipalName"]' >/dev/null 2>&1 \
    || echo "FAIL changing the e-mail mapper ($mapper)"
r=$(token "$LONG"); [ "$r" = 200 ] && echo "PASS with the e-mail mapper on userPrincipalName, $LONG signs in" \
    || echo "NOTE with the e-mail mapper on userPrincipalName, $LONG is still refused (HTTP $r)"
[ "$(token alice)" = 200 ] && echo "PASS the short name still signs in after that change" \
    || echo "FAIL the short name after the mapper change"
echo "NOTE alice in Keycloak after it: $(kc get users -r spike -q username=alice --fields username,email 2>/dev/null \
    | tr -d '\n ')"

echo "--- Q17.5 Wi-Fi: PEAP through FreeRADIUS (step 5)"
sslcert=$(docker run --rm --entrypoint getent s0/radius group ssl-cert | cut -d: -f3)
new_password "$W/secrets/radius_secret"; sudo chown 610:610 "$W/secrets/radius_secret"
docker rm -f s0-radius >/dev/null 2>&1
docker run -d --name s0-radius --network s0net --ip 10.97.0.70 --user 610:610 --group-add "$sslcert" --cap-drop ALL \
    --security-opt no-new-privileges:true --read-only --tmpfs /tmp:size=8m \
    --tmpfs /run/freeradius:size=8m,uid=610,gid=610 --memory 128m \
    -v "$W/winbindd:/run/samba/winbindd:ro" -v "$W/data/state/winbindd_privileged:/data/state/winbindd_privileged:ro" \
    -v "$W/data/etc/smb.conf:/etc/samba/smb.conf:ro" -v "$W/secrets/radius_secret:/run/secrets/radius_secret:ro" \
    --entrypoint /usr/local/bin/radius.sh s0/radius >/dev/null
sleep 6
peap() {  # identity -> 0 when eapol_test gets Access-Accept with alice's password
    (umask 077; printf 'network={\n key_mgmt=WPA-EAP\n eap=PEAP\n identity="%s"\n password="%s"\n phase2="auth=MSCHAPV2"\n}\n' \
        "$1" "$(cat "$W/secrets/alice")" > "$W/eap.conf")
    docker run --rm --network s0net -v "$W/eap.conf:/eap.conf:ro" --entrypoint eapol_test s0/radius \
        -c /eap.conf -a 10.97.0.70 -s "$(cat "$W/secrets/radius_secret")" > "$W/eapol.log" 2>&1
    grep -q "^SUCCESS" "$W/eapol.log"
}
peap alice && echo "PASS PEAP by the short name" \
    || { echo "FAIL PEAP by the short name"; docker logs s0-radius 2>&1 | grep -iE "ntlm_auth|mschap|reject" | tail -5; }
peap "$LONG" && echo "PASS PEAP as $LONG" \
    || { echo "NOTE PEAP as $LONG is refused:"; docker logs s0-radius 2>&1 | grep -iE "ntlm_auth|mschap|reject" | tail -3; }
docker rm -f s0-kc s0-radius s0-linux >/dev/null 2>&1
