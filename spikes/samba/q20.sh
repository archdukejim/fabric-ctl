#!/bin/bash
# S0 spike Q20: what same-domain mode's design rests on (manual 1.4.1.15.5). Q14 proved the mode itself; this asks the
# four points it left: file zones of BIND's own beneath the DLZ zone, a split network, real ACME clients through the
# alias, and the publisher's writes with a member's refusal. A separate domain (lan.test) and containers (s0-dcx,
# s0-bindx, s0-res, s0-pebble); needs the images, and pulls pebble, lego and certbot.
#   sudo bash spikes/samba/q20.sh
. "$(dirname "$0")/common.sh"
X=$W/q20; XIP=10.97.0.20; RIP=10.97.0.21; PIP=10.97.0.22; SPLIT=10.97.0.201
C=(-s /data/etc/smb.conf)
echo "--- Q20"
build_images && echo "images built"
docker rm -f s0-dcx s0-bindx s0-res s0-pebble >/dev/null 2>&1; sudo rm -rf "${X:?}"; mkdir -p "$X"
new_password "$X/admin_password"
docker network inspect s0net >/dev/null 2>&1 || docker network create --subnet 10.97.0.0/24 s0net >/dev/null
docker run -d --name s0-dcx --hostname dc1.lan.test --network s0net --ip "$XIP" --dns "$XIP" \
    --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add SETUID --cap-add SETGID \
    --security-opt no-new-privileges:true --read-only --tmpfs /run:size=16m --tmpfs /tmp:size=64m \
    --tmpfs /var/log/samba:size=16m --memory 512m -e REALM=LAN.TEST -e DOMAIN=LANX -e HOST_IP="$XIP" \
    -v "$X/data:/data" -v "$X/admin_password:/run/secrets/admin_password:ro" s0/dc >/dev/null
for _ in $(seq 1 60); do docker logs s0-dcx 2>&1 | grep -q "Starting process" && break; sleep 2; done; sleep 10
docker run --rm --entrypoint tsig-keygen s0/bind -a hmac-sha256 acme > "$X/acme.key"
sudo chown 600:600 "$X/acme.key"; sudo chmod 400 "$X/acme.key"

# Purpose: BIND beside the DC, with one of this spike's configurations.
# Inputs:  $1 — the named.conf to run. Returns: after BIND has had 8 s to load. Fails: never.
# Feeds:   this script.
start_bindx() {
    docker rm -f s0-bindx >/dev/null 2>&1
    docker run -d --name s0-bindx --network container:s0-dcx --cap-drop ALL --security-opt no-new-privileges:true \
        --read-only --tmpfs /tmp:size=16m --tmpfs /var/tmp:size=16m,uid=600,gid=600 \
        --tmpfs /run/named:size=8m,uid=600,gid=600 --tmpfs /var/cache/bind:size=16m,uid=600,gid=600 --memory 128m \
        -v "$X/data/bind-dns:/data/bind-dns" -v "$X/data/etc/smb.conf:/etc/samba/smb.conf:ro" \
        -v "$1:/etc/bind/named.conf:ro" -v "$HERE/bind-q20:/zones:ro" -v "$X/acme.key:/run/secrets/acme.key:ro" \
        --entrypoint sh s0/bind -c 'cp /zones/db.acme /zones/db.dhcp /zones/db.sub /zones/db.chal /var/cache/bind/ && exec /usr/local/bin/dlz.sh' \
        >/dev/null
    sleep 8
}
start_bindx "$HERE/bind-q20/named.conf"
docker logs s0-bindx 2>&1 | grep -q "configured writeable zone 'lan.test'" \
    && echo "PASS BIND serves the domain from AD's database, with views and file zones beneath it" \
    || { echo "FAIL BIND"; docker logs s0-bindx 2>&1 | grep -iE "error|fail" | tail -5; }
docker run -d --name s0-res --network s0net --ip "$RIP" --cap-drop ALL --security-opt no-new-privileges:true \
    --read-only --tmpfs /tmp:size=16m --tmpfs /run/named:size=8m,uid=600,gid=600 \
    --tmpfs /var/cache/bind:size=16m,uid=600,gid=600 --memory 128m \
    -v "$HERE/bind-q20/resolver.conf:/etc/bind/resolver.conf:ro" -v "$HERE/bind-q20/db.split.rpz:/etc/bind/db.split.rpz:ro" \
    --entrypoint /usr/sbin/named s0/bind -g -c /etc/bind/resolver.conf >/dev/null
sleep 4
# dig from an address of the spike network: $1 — the client's address or "any"; the rest — dig's arguments
ask() { local ip=(); [ "$1" = any ] || ip=(--ip "$1"); docker run --rm --network s0net "${ip[@]}" --entrypoint dig s0/dc +short +tries=1 +time=3 "${@:2}"; }
rcode() { local ip=(); [ "$1" = any ] || ip=(--ip "$1"); docker run --rm --network s0net "${ip[@]}" --entrypoint dig s0/dc +tries=1 +time=3 "${@:2}" | sed -n 's/.*status: \([A-Z]*\).*/\1/p'; }
dns() { docker exec s0-dcx samba-tool dns "$1" 127.0.0.1 lan.test "${@:2}" "${C[@]}" -P; }
dns add www A 10.97.0.80 >/dev/null 2>&1; dns add ns A "$XIP" >/dev/null 2>&1

echo "--- Q20.1 file zones of BIND's own beneath the DLZ zone"
[ "$(ask any @"$XIP" host1.dhcp.lan.test)" = 10.97.0.61 ] && echo "PASS BIND answers a name of dhcp.lan.test from its file zone, with no delegation in AD's zone" \
    || echo "FAIL dhcp.lan.test asked of BIND: $(rcode any @"$XIP" host1.dhcp.lan.test)"
[ "$(ask any @"$XIP" box.sub.lan.test)" = 10.97.0.62 ] && echo "PASS and a name of a zone added under the domain" \
    || echo "FAIL sub.lan.test asked of BIND"
[ "$(rcode any @"$XIP" nothing.dhcp.lan.test)" = NXDOMAIN ] && echo "PASS a name the file zone lacks is \"no such name\" (the file zone decides, not AD's)" \
    || echo "NOTE a name the file zone lacks: $(rcode any @"$XIP" nothing.dhcp.lan.test)"
[ "$(ask any @"$RIP" host1.dhcp.lan.test)" = 10.97.0.61 ] && [ "$(ask any @"$RIP" www.lan.test)" = 10.97.0.80 ] \
    && echo "PASS the resolver, sending the domain whole to BIND, resolves both a name of AD's zone and one of the file zone" \
    || echo "FAIL through the resolver: $(ask any @"$RIP" host1.dhcp.lan.test) / $(ask any @"$RIP" www.lan.test)"
for z in dhcp sub acme; do
    r=$(dns add "$z" NS ns.lan.test. 2>&1) && echo "PASS the delegation of $z.lan.test is written into AD's zone as an NS record" \
        || echo "NOTE the NS record of $z.lan.test was not taken: $(echo "$r" | tail -1)"
done
[ "$(ask any @"$XIP" host1.dhcp.lan.test)" = 10.97.0.61 ] && [ "$(ask any @"$RIP" box.sub.lan.test)" = 10.97.0.62 ] \
    && echo "PASS with the delegations written, the file zones still answer, directly and through the resolver" \
    || echo "FAIL after the delegations: $(ask any @"$XIP" host1.dhcp.lan.test) / $(ask any @"$RIP" box.sub.lan.test)"
echo "NOTE NS of dhcp.lan.test as BIND gives it: $(ask any @"$XIP" NS dhcp.lan.test | tr '\n' ' ')"

echo "--- Q20.2 a split network"
r=$(ask "$SPLIT" @"$XIP" www.lan.test); c=$(rcode "$SPLIT" @"$XIP" www.lan.test)
[ -z "$r" ] && echo "NOTE a split network's client asking BIND itself gets no name of the domain ($c): the DLZ is the default view's" \
    || echo "NOTE a split network's client asking BIND itself is answered: $r"
[ "$(ask "$SPLIT" @"$XIP" host1.dhcp.lan.test)" = 10.97.0.61 ] && echo "PASS but a file zone's name, shared by in-view, it does get" \
    || echo "NOTE a file zone's name from the split view: $(rcode "$SPLIT" @"$XIP" host1.dhcp.lan.test)"
[ "$(ask "$SPLIT" @"$RIP" www.lan.test)" = 10.97.0.99 ] && echo "PASS through the resolver, the split network gets its own answer for a name of the domain" \
    || echo "FAIL the split answer: $(ask "$SPLIT" @"$RIP" www.lan.test)"
[ "$(ask "$SPLIT" @"$RIP" ns.lan.test)" = "$XIP" ] && [ "$(ask any @"$RIP" www.lan.test)" = 10.97.0.80 ] \
    && echo "PASS and every other name of the domain as everyone gets it; everyone else gets the real answer" \
    || echo "FAIL the rest through the resolver: $(ask "$SPLIT" @"$RIP" ns.lan.test) / $(ask any @"$RIP" www.lan.test)"
# a second DLZ in the split view, on the same database: does BIND load it, and answer?
sed 's#// @SPLIT_DLZ@#dlz "AD DNS Zone 2" { database "dlopen @LIB@/samba/bind9/dlz_bind9_18.so --url=/data/bind-dns/dns/sam.ldb"; };#' \
    "$HERE/bind-q20/named.conf" > "$X/named-two.conf"
start_bindx "$X/named-two.conf"
if [ "$(docker inspect -f '{{.State.Running}}' s0-bindx 2>/dev/null)" = true ]; then
    r=$(ask "$SPLIT" @"$XIP" www.lan.test); d=$(ask any @"$XIP" www.lan.test)
    echo "NOTE with a DLZ in each view BIND runs; the split client gets: ${r:-nothing}; the default view: ${d:-nothing}"
else
    echo "NOTE with a DLZ in each view BIND does not start: $(docker logs s0-bindx 2>&1 | grep -iE "error|fail|dlz" | tail -2 | tr '\n' ' ')"
fi
start_bindx "$HERE/bind-q20/named.conf"

echo "--- Q20.4 the publisher's writes, and a member's refusal"
ok=1
chk() { [ "$(ask any @"$XIP" "${@:2}")" = "$1" ] || { ok=0; echo "FAIL $* gave: $(ask any @"$XIP" "${@:2}")"; }; }
dns add six AAAA fd00::6 >/dev/null 2>&1;            chk fd00::6 AAAA six.lan.test
dns add alias CNAME www.lan.test. >/dev/null 2>&1;   chk www.lan.test. CNAME alias.lan.test
dns add mx MX "mail.lan.test. 10" >/dev/null 2>&1;   chk "10 mail.lan.test." MX mx.lan.test
dns add txt TXT hello >/dev/null 2>&1;               chk '"hello"' TXT txt.lan.test
dns add _svc._tcp SRV "ns.lan.test. 443 0 100" >/dev/null 2>&1; chk "0 100 443 ns.lan.test." SRV _svc._tcp.lan.test
[ $ok = 1 ] && echo "PASS each record type written on the DC answers through BIND at once (AAAA, CNAME, MX, TXT, SRV)"
dns update www A 10.97.0.80 10.97.0.81 >/dev/null 2>&1
[ "$(ask any @"$XIP" www.lan.test)" = 10.97.0.81 ] && echo "PASS a changed record answers at once, with no restart" \
    || echo "FAIL the change: $(ask any @"$XIP" www.lan.test)"
dns delete txt TXT hello >/dev/null 2>&1
[ -z "$(ask any @"$XIP" TXT txt.lan.test)" ] && echo "PASS a removed record is gone at once" || echo "FAIL the removal"
# a member machine: its own name it may register, a name the DC wrote it may not change
docker exec s0-dcx samba-tool computer create pc1 "${C[@]}" >/dev/null 2>&1
new_password "$X/pc1"
docker exec -i s0-dcx sh -c "umask 077; cat > /tmp/pw" < "$X/pc1"
docker exec s0-dcx python3 /usr/local/bin/setpass.py /data/etc/smb.conf 'pc1$' /tmp/pw >/dev/null 2>&1 || echo "FAIL pc1's password"
docker exec s0-dcx rm -f /tmp/pw
printf '[libdefaults]\n default_realm = LAN.TEST\n dns_lookup_kdc = false\n rdns = false\n[realms]\n LAN.TEST = {\n  kdc = %s\n }\n[domain_realm]\n .lan.test = LAN.TEST\n' \
    "$XIP" > "$X/krb5.conf"
printf 'server dc1.lan.test\nzone lan.test\nupdate add pc1.lan.test 60 A 10.97.0.50\nsend\n' > "$X/own.upd"
printf 'server dc1.lan.test\nzone lan.test\nupdate delete www.lan.test A\nupdate add www.lan.test 60 A 10.97.0.66\nsend\n' > "$X/theirs.upd"
member() {  # an nsupdate file -> nsupdate's output, signed with pc1's Kerberos ticket
    docker run --rm -i --network s0net --dns "$XIP" -v "$X/krb5.conf:/etc/krb5.conf:ro" -v "$1:/upd:ro" --entrypoint sh s0/dc \
        -c "kinit 'pc1\$@LAN.TEST' >/dev/null 2>&1 || echo NOTICKET; nsupdate -g /upd 2>&1" < "$X/pc1"
}
r=$(member "$X/own.upd")
[ -z "$r" ] && [ "$(ask any @"$XIP" pc1.lan.test)" = 10.97.0.50 ] && echo "PASS a member registers its own name with a Kerberos-signed update" \
    || echo "FAIL the member's own name: $r"
r=$(member "$X/theirs.upd")
[ "$(ask any @"$XIP" www.lan.test)" = 10.97.0.81 ] && echo "PASS a member's update of a name the DC wrote is refused, the record unchanged: $(echo "$r" | grep -oiE 'REFUSED|NOTAUTH|SERVFAIL' | head -1)" \
    || echo "FAIL a member changed a record the DC wrote: www is now $(ask any @"$XIP" www.lan.test)"

echo "--- Q20.3 real ACME clients through the alias"
# the ACME server asks through the resolver, as a validator does: asked of BIND itself (which does not recurse) it
# found no TXT record behind the alias, at this spike's second run
docker pull -q ghcr.io/letsencrypt/pebble:latest >/dev/null 2>&1 && docker pull -q goacme/lego:latest >/dev/null 2>&1 \
    && docker pull -q certbot/dns-rfc2136:latest >/dev/null 2>&1 || echo "NOTE an image could not be pulled"
docker run -d --name s0-pebble --network s0net --ip "$PIP" -e PEBBLE_VA_NOSLEEP=1 -e PEBBLE_WFE_NONCEREJECT=0 \
    ghcr.io/letsencrypt/pebble:latest -config test/config/pebble-config.json -dnsserver "$RIP:53" >/dev/null
sleep 5
docker cp s0-pebble:/test/certs/pebble.minica.pem "$X/pebble.pem" >/dev/null 2>&1 || echo "NOTE pebble's CA certificate was not found"
for n in web web2; do dns add "_acme-challenge.$n" CNAME "$n.acme.lan.test." >/dev/null 2>&1; done
# the key's secret, from its file into 0600 files, never on a command line
(umask 077
 s=$(sudo sed -n 's/.*secret "\(.*\)";.*/\1/p' "$X/acme.key")
 printf 'RFC2136_NAMESERVER=%s:53\nRFC2136_TSIG_KEY=acme\nRFC2136_TSIG_ALGORITHM=hmac-sha256.\nRFC2136_TSIG_SECRET=%s\nLEGO_CA_CERTIFICATES=/pebble.pem\n' "$XIP" "$s" > "$X/lego.env"
 printf 'dns_rfc2136_server = %s\ndns_rfc2136_name = acme\ndns_rfc2136_secret = %s\ndns_rfc2136_algorithm = HMAC-SHA256\n' "$XIP" "$s" > "$X/certbot.ini")
docker run --rm --network s0net --dns "$XIP" --add-host "pebble:$PIP" --env-file "$X/lego.env" -v "$X/pebble.pem:/pebble.pem:ro" \
    goacme/lego:latest run --server https://pebble:14000/dir --email admin@lan.test --accept-tos --dns rfc2136 \
    --dns.resolvers "$XIP:53" --domains web.lan.test --path /tmp/lego > "$X/lego.log" 2>&1 \
    && echo "PASS lego issues a certificate for web.lan.test through the alias into the ACME zone" \
    || echo "FAIL lego: $(grep -iE "error|fail|could not" "$X/lego.log" | tail -2 | cut -c1-300)"
docker run --rm --network s0net --dns "$XIP" --add-host "pebble:$PIP" -v "$X/certbot.ini:/ini:ro" certbot/dns-rfc2136:latest \
    certonly -n --agree-tos --register-unsafely-without-email --dns-rfc2136 --dns-rfc2136-credentials /ini \
    --dns-rfc2136-propagation-seconds 5 --server https://pebble:14000/dir --no-verify-ssl -d web2.lan.test > "$X/certbot.log" 2>&1 \
    && echo "PASS certbot's RFC 2136 plug-in issues a certificate for web2.lan.test through the alias" \
    || echo "NOTE certbot's RFC 2136 plug-in does not: $(grep -iE "error|refused|fail|notauth" "$X/certbot.log" | tail -2 | cut -c1-300)"
echo "--- Q20.5 a challenge name as a zone of its own, for a client that follows no alias"
docker run --rm --network s0net --dns "$XIP" --add-host "pebble:$PIP" -v "$X/certbot.ini:/ini:ro" certbot/dns-rfc2136:latest \
    certonly -n --agree-tos --register-unsafely-without-email --dns-rfc2136 --dns-rfc2136-credentials /ini \
    --dns-rfc2136-propagation-seconds 5 --server https://pebble:14000/dir --no-verify-ssl -d web3.lan.test > "$X/certbot3.log" 2>&1 \
    && echo "PASS certbot's RFC 2136 plug-in, unchanged, issues a certificate for web3.lan.test when its challenge name is a file zone" \
    || echo "FAIL certbot with the challenge name as a zone: $(grep -iE "error|refused|fail|notauth" "$X/certbot3.log" | tail -2 | cut -c1-300)"
rm -f "$X/lego.env" "$X/certbot.ini"
[ "${KEEP:-}" = 1 ] || docker rm -f s0-dcx s0-bindx s0-res s0-pebble >/dev/null 2>&1
