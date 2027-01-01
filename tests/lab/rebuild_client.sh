#!/bin/bash
# -----------------------------------------------------------------------
# The rebuild campaign's client (manual 3.1.5.NEW-rebuild-campaign), on a lab machine that runs neither fabric nor a
# proxy (the router): what somebody's browser sees. It trusts only the root it was given before the rebuild
# (/root/fabric-old-root.crt) and asks fabric's DNS itself. Prints one line per fact, the same lines on every run:
#
#   rebuild_client.sh <domain> <fabric's address>
#
#   dns <name> <answer>                 each name of the old zone, and the text at the domain's own name
#   tls <name>:<port> verify=<code> serial=<serial>     the certificate served, checked against the old root
#   page <name>:<port> <what the proxy answered>
# -----------------------------------------------------------------------
set -uo pipefail
D="${1:?the domain}"; F="${2:?the address of fabric}"
case "$F" in 10.88.0.*) ;; *) echo "refused: $F is not a lab address (10.88.0.0/24, manual 3.1.5.1)" >&2; exit 2 ;; esac
ROOT=/root/fabric-old-root.crt
[ -s "$ROOT" ] || { echo "refused: $ROOT is not there (the campaign puts it there before the rebuild)" >&2; exit 2; }
for n in caddy app nginx backend; do
    echo "dns $n.$D $(dig "@$F" +time=3 +tries=2 +short "$n.$D" A | tr '\n' ' ')"
done
echo "dns $D TXT $(dig "@$F" +time=3 +tries=2 +short "$D" TXT | tr '\n' ' ')"
for at in "caddy.$D:443" "app.$D:443" "nginx.$D:8443"; do
    name="${at%%:*}"; port="${at##*:}"
    ip=$(dig "@$F" +time=3 +tries=2 +short "$name" A | head -1)
    seen=$(echo | openssl s_client -connect "${ip:-192.0.2.1}:$port" -servername "$name" -CAfile "$ROOT" \
           -verify_hostname "$name" 2>/dev/null)
    code=$(echo "$seen" | sed -n 's/.*Verify return code: \([0-9]*\).*/\1/p' | head -1)
    serial=$(echo "$seen" | openssl x509 -noout -serial 2>/dev/null | cut -d= -f2)
    echo "tls $at verify=${code:-none} serial=${serial:-none}"
    path=/marker.txt; [ "$name" = "app.$D" ] && path=/
    page=$(curl -sS --max-time 8 --cacert "$ROOT" --resolve "$name:$port:${ip:-192.0.2.1}" \
           "https://$name:$port$path" 2>&1 | head -c 120 | tr '\n' ' ')
    echo "page $at $page"
done
