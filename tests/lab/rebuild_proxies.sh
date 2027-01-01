#!/bin/bash
# -----------------------------------------------------------------------
# The rebuild campaign's proxies (manual 3.1.5.NEW-rebuild-campaign, design 1.3.7.16.5), as root on the lab VM that
# is not fabric (g23-vm-ub26-2): what an owner's Caddy and nginx are, set up once against the old install.
#
#   rebuild_proxies.sh setup <domain> <fabric's address>   Caddy (80, 443) with a certificate from fabric's ACME by
#       HTTP-01 for caddy.<domain> and app.<domain>; nginx (8443) with one by DNS-01 (certbot's rfc2136 plugin and a
#       TSIG key) for nginx.<domain>; both proxy to backend.<domain>, a name of the domain; the app behind Caddy
#   rebuild_proxies.sh renew <domain>                       both renew now, as their timers would in a month
#
# setup needs, put there by the campaign (each 0600, root's): /root/fabric-root.crt (fabric's root CA),
# /root/rfc2136.ini (the TSIG key's settings, 4.5.1.6), /root/client-secret (the app's), /root/rebuild_app.py.
# renew changes no setting: certbot renews with its own account and key; Caddy's certificate for caddy.<domain> is
# moved aside (to /root/caddy-cert-before-renewal, never removed) and Caddy restarted, so it asks for a new one with
# the ACME account it has. Only lab addresses are accepted.
# -----------------------------------------------------------------------
set -euo pipefail
MODE="${1:-}"; D="${2:-}"
[ -n "$D" ] && { [ "$MODE" = setup ] || [ "$MODE" = renew ]; } || { sed -n '3,17p' "$0"; exit 2; }
ROOT=/usr/local/share/ca-certificates/fabric-lab-root.crt
ACME="https://ca.$D/acme/acme/directory"

if [ "$MODE" = renew ]; then
    REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt certbot renew --force-renewal --non-interactive \
        > /root/certbot-renew.log 2>&1 || { tail -5 /root/certbot-renew.log; echo "certbot did not renew"; exit 1; }
    # Caddy has no renew-now command: its certificate is moved aside, and it asks again with the account it has
    mapfile -t held < <(find /var/lib/caddy -type d -name "caddy.${D:?}" -path '*/certificates/*')
    [ "${#held[@]}" -eq 1 ] || { echo "Caddy holds ${#held[@]} certificate folders for caddy.$D, not one"; exit 1; }
    [ ! -e /root/caddy-cert-before-renewal ] || { echo "/root/caddy-cert-before-renewal is there already"; exit 1; }
    systemctl stop caddy
    mv -- "${held[0]}" /root/caddy-cert-before-renewal
    systemctl start caddy
    echo renewed
    exit 0
fi

F="${3:-}"
case "$F" in 10.88.0.*) ;; *) echo "refused: $F is not a lab address (10.88.0.0/24, manual 3.1.5.1)" >&2; exit 2 ;; esac
for f in /root/fabric-root.crt /root/rfc2136.ini /root/client-secret /root/rebuild_app.py; do
    [ -s "$f" ] || { echo "refused: $f is not there (the campaign puts it there first)" >&2; exit 2; }
done

echo "--- packages (from Ubuntu's archive, through the router), before this machine's DNS is fabric's"
export DEBIAN_FRONTEND=noninteractive
for i in 1 2 3; do apt-get update -qq && break; sleep 30; done
apt-get install -y -qq nginx certbot python3-certbot-dns-rfc2136 >/dev/null
rm -f -- /etc/nginx/sites-enabled/default          # nginx leaves port 80 to Caddy
systemctl restart nginx
apt-get install -y -qq caddy >/dev/null

echo "--- fabric's root trusted, and fabric's DNS used"
install -m 0644 /root/fabric-root.crt "$ROOT"
update-ca-certificates >/dev/null
# in the machine's own network settings (netplan names the lab's NIC as the link is named, 3.1.5.3), as an owner's
# machine has it: a setting made with resolvectl alone is lost when the network is configured again (run 1)
LINK=$(ip -o route show default | awk '{print $5; exit}')
netplan set "ethernets.$LINK.nameservers.addresses=null"      # set alone adds to the list: the old server stays first
netplan set "ethernets.$LINK.nameservers.addresses=[$F]"
netplan apply
for i in $(seq 1 12); do getent hosts "ca.$D" >/dev/null && break; sleep 5; done
for n in ca caddy app nginx backend sso; do
    getent hosts "$n.$D" >/dev/null || { echo "refused: $n.$D does not resolve through fabric at $F" >&2; exit 1; }
done
resolvectl dns "$LINK" | grep -q "$F" || { echo "refused: $LINK does not use fabric's DNS at $F" >&2; exit 1; }

echo "--- what the proxies proxy to, and the app"
install -d -m 0755 /srv/rebuild-backend
echo "rebuild-backend" > /srv/rebuild-backend/marker.txt
cat > /etc/systemd/system/rebuild-backend.service <<UNIT
[Unit]
Description=The rebuild campaign's backend (a page the proxies proxy to)
[Service]
DynamicUser=yes
ExecStart=/usr/bin/python3 -m http.server 9001 --directory /srv/rebuild-backend
Restart=on-failure
[Install]
WantedBy=multi-user.target
UNIT
cat > /etc/systemd/system/rebuild-app.service <<UNIT
[Unit]
Description=The rebuild campaign's app (signs people in through fabric)
[Service]
ExecStart=/usr/bin/python3 /root/rebuild_app.py --issuer https://sso.$D/realms/$D --client rebuild-app \\
    --secret-file /root/client-secret --ca /root/fabric-root.crt --port 9000
Restart=on-failure
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable -q --now rebuild-backend rebuild-app

echo "--- Caddy: certificates by HTTP-01 from fabric's ACME"
cat > /etc/caddy/Caddyfile <<CADDY
(fabric) {
	tls {
		issuer acme {
			dir $ACME
			trusted_roots $ROOT
			disable_tlsalpn_challenge
		}
	}
}
caddy.$D {
	import fabric
	reverse_proxy backend.$D:9001
}
app.$D {
	import fabric
	reverse_proxy 127.0.0.1:9000
}
CADDY
systemctl restart caddy

echo "--- nginx: a certificate by DNS-01 (certbot, the TSIG key), on port 8443"
REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt certbot certonly --non-interactive --agree-tos \
    --register-unsafely-without-email --server "$ACME" --dns-rfc2136 --dns-rfc2136-credentials /root/rfc2136.ini \
    --dns-rfc2136-propagation-seconds 15 --deploy-hook "systemctl reload nginx" -d "nginx.$D" \
    > /root/certbot-first.log 2>&1 || { tail -8 /root/certbot-first.log; echo "certbot got no certificate"; exit 1; }
cat > /etc/nginx/conf.d/rebuild.conf <<NGINX
server {
    listen 8443 ssl;
    server_name nginx.$D;
    ssl_certificate /etc/letsencrypt/live/nginx.$D/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/nginx.$D/privkey.pem;
    resolver $F valid=10s;                # the name is asked again, so a rebuilt DNS is used without a restart
    location / {
        set \$backend "http://backend.$D:9001";
        proxy_pass \$backend;
    }
}
NGINX
nginx -t 2>/dev/null && systemctl reload nginx

echo "--- both serve"
for i in $(seq 1 36); do
    curl -fsS --max-time 5 "https://caddy.$D/marker.txt" 2>/dev/null | grep -qx rebuild-backend \
        && curl -fsS --max-time 5 "https://app.$D/" 2>/dev/null | grep -q rebuild-app && break
    sleep 5
done
curl -fsS --max-time 5 "https://caddy.$D/marker.txt" | grep -qx rebuild-backend
curl -fsS --max-time 5 "https://app.$D/" | grep -q rebuild-app
curl -fsS --max-time 5 "https://nginx.$D:8443/marker.txt" | grep -qx rebuild-backend
echo "proxies ready"
