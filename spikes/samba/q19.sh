#!/bin/bash
# S0 spike Q19: a password carried into a new domain (manual 2.1.9.30, its second open point). A person of an old
# domain is made again in a new one, and the old domain's password hash is written onto the new account, as the
# carry-over would do it. Does the old password then sign in: over SMB (NTLM), in Kerberos, and what does a first
# sign-in with the password itself repair? Two DCs, no BIND; needs only the DC image.
#   sudo bash spikes/samba/q19.sh
. "$(dirname "$0")/common.sh"
P=$W/carry; OLD_IP=10.97.0.130; NEW_IP=10.97.0.140
C=(-s /data/etc/smb.conf)
echo "--- Q19"
docker build -q -t s0/dc "$HERE/dc" >/dev/null && echo "image built"
docker rm -f s0-old s0-new >/dev/null 2>&1; sudo rm -rf "${P:?}"; mkdir -p "$P"
docker network inspect s0net >/dev/null 2>&1 || docker network create --subnet 10.97.0.0/24 s0net >/dev/null

# Purpose: one DC with a fresh domain <name>.root.test.
# Inputs:  $1 — old or new; $2 — its address.
# Returns: when samba has started. Fails: never; the checks below say what broke.
# Feeds:   this script.
start_one() {
    local n=$1 ip=$2 d=$P/$1
    mkdir -p "$d"; new_password "$d/admin_password"
    docker run -d --name "s0-$n" --hostname "dc1.$n.root.test" --network s0net --ip "$ip" --dns "$ip" \
        --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add SETUID --cap-add SETGID \
        --security-opt no-new-privileges:true --read-only --tmpfs /run:size=16m --tmpfs /tmp:size=64m \
        --tmpfs /var/log/samba:size=16m --memory 512m -e REALM="${n^^}.ROOT.TEST" -e DOMAIN="${n^^}" -e HOST_IP="$ip" \
        -v "$d/data:/data" -v "$d/admin_password:/run/secrets/admin_password:ro" s0/dc >/dev/null
    for _ in $(seq 1 60); do docker logs "s0-$n" 2>&1 | grep -q "Starting process" && break; sleep 2; done; sleep 10
}
start_one old "$OLD_IP"; start_one new "$NEW_IP"
old() { docker exec s0-old "$@"; }; new() { docker exec s0-new "$@"; }
setpw() {  # container user password-file
    docker exec -i "$1" sh -c "umask 077; cat > /tmp/pw" < "$3"
    docker exec "$1" python3 /usr/local/bin/setpass.py /data/etc/smb.conf "$2" /tmp/pw >/dev/null 2>&1
    docker exec "$1" rm -f /tmp/pw
}
smb() {  # address netbios password-file -> 0 when alice opens the share by password (NTLM)
    (umask 077; printf 'username=alice\npassword=%s\ndomain=%s\n' "$(cat "$3")" "$2" > "$P/smb.auth")
    docker run --rm --network s0net -v "$P/smb.auth:/auth:ro" --entrypoint smbclient s0/dc //"$1"/netlogon -A /auth \
        -c ls >/dev/null 2>&1
}
printf '[libdefaults]\n default_realm = NEW.ROOT.TEST\n dns_lookup_kdc = false\n rdns = false\n[realms]\n NEW.ROOT.TEST = {\n  kdc = %s\n }\n' \
    "$NEW_IP" > "$P/krb5.conf"
krb() {  # password-file -> the ticket's encryption type, or nothing when kinit fails
    docker run --rm -i --network s0net -v "$P/krb5.conf:/etc/krb5.conf:ro" --entrypoint sh s0/dc -c \
        "kinit alice@NEW.ROOT.TEST >/dev/null 2>&1 && klist -e | sed -n 's/.*Etype (skey, tkt): //p' | head -1" < "$1"
}

old samba-tool user create alice --random-password "${C[@]}" >/dev/null 2>&1
new_password "$P/alice"; setpw s0-old alice "$P/alice"
smb "$OLD_IP" OLD "$P/alice" || echo "FAIL alice cannot sign in at her old domain"
# the new domain: alice made again with a password nobody knows
new samba-tool user create alice --random-password "${C[@]}" >/dev/null 2>&1
smb "$NEW_IP" NEW "$P/alice" && echo "FAIL the old password works in the new domain before anything is carried" \
    || echo "PASS before the carry-over, the old password is refused in the new domain"

echo "--- Q19.1 the hash carried"
# the hash never on a command line: read into a 0600 file, written from it
(umask 077; old ldbsearch -H /data/private/sam.ldb "(sAMAccountName=alice)" unicodePwd 2>/dev/null \
    | sed -n 's/^unicodePwd:: //p' > "$P/hash")
[ -s "$P/hash" ] && echo "PASS the old domain gives up the password's hash to root on its DC" || echo "FAIL no hash read"
(umask 077; printf 'dn: CN=alice,CN=Users,DC=new,DC=root,DC=test\nchangetype: modify\nreplace: unicodePwd\nunicodePwd:: %s\n' \
    "$(cat "$P/hash")" > "$P/carry.ldif")
docker exec -i s0-new sh -c "umask 077; cat > /tmp/carry.ldif" < "$P/carry.ldif"
new ldbmodify -H /data/private/sam.ldb --controls=local_oid:1.3.6.1.4.1.7165.4.3.12:0 /tmp/carry.ldif > "$P/carry.log" 2>&1 \
    && echo "PASS the new domain takes the hash as it is (the control that skips hashing)" \
    || echo "FAIL writing the hash: $(tail -1 "$P/carry.log")"
new rm -f /tmp/carry.ldif
smb "$NEW_IP" NEW "$P/alice" && echo "PASS the old password signs in at the new domain by NTLM (SMB)" \
    || echo "FAIL the old password by NTLM at the new domain"
e=$(krb "$P/alice"); [ -n "$e" ] && echo "NOTE Kerberos with the old password works in the new domain, as: $e" \
    || echo "NOTE Kerberos with the old password fails in the new domain: its keys were made from the old realm's name"

echo "--- Q19.2 a first sign-in that knows the password"
# what fabric's own sign-in could do once: it holds the password the person typed, checked by NTLM, and sets it again
setpw s0-new alice "$P/alice"
e=$(krb "$P/alice"); [ -n "$e" ] && echo "PASS after the password is set again from itself, Kerberos works: $e" \
    || echo "FAIL Kerberos after the password was set again"
smb "$NEW_IP" NEW "$P/alice" && echo "PASS and NTLM still works" || echo "FAIL NTLM after the password was set again"
docker rm -f s0-old s0-new >/dev/null 2>&1
