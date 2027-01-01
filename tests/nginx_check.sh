#!/bin/bash
# nginx -t against the rendered config, with dummy certs at every referenced path; then the rendered config running
# in a real nginx, for what plain HTTP serves where (the landing page at /info/, 2.1.4.6, manual 1.4.2.5).
set -euo pipefail
R="$1/nginx"   # render.py output dir
W=$(mktemp -d)
rm -rf "$W"; mkdir -p "$W/certs" "$W/www" "$W/conf.d"
# the snippets setup writes at run time (nginx includes them by name)
echo "# test" > "$W/conf.d/client-crl.inc"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$W/k.pem" -out "$W/c.pem" -days 1 -subj /CN=x 2>/dev/null
# the proxied apps' files render.py wrote (1.8.10.6) are tested with nginx.conf, their certificates stood in too
cat "$R/nginx.conf" "$R"/apps.d/*.conf | grep -oE '/etc/nginx/certs/[^;]+' | sort -u | while read -r p; do
  rel="${p#/etc/nginx/certs/}"; mkdir -p "$W/certs/$(dirname "$rel")"
  case "$p" in *privkey.pem) cp "$W/k.pem" "$W/certs/$rel" ;; *) cp "$W/c.pem" "$W/certs/$rel" ;; esac
done
IMAGE="$(python3 "$(dirname "$0")/image_ref.py" nginx)"
out=$(docker run --rm -v "$R/nginx.conf:/etc/nginx/nginx.conf:ro" -v "$W/certs:/etc/nginx/certs:ro" -v "$W/conf.d:/etc/nginx/conf.d:ro" \
  -v "$R/apps.d:/etc/nginx/apps.d:ro" "$IMAGE" nginx -t 2>&1)
echo "$out" | grep -E 'nginx:'
grep -q 'test is successful' <<<"$out" || { rm -rf "$W"; echo "FAIL nginx -t"; exit 1; }
echo "PASS nginx -t"
# an app that signs in with no Keycloak is a placeholder (1.8.10.9): nginx takes its file, its certificate stood in
mkdir -p "$W/certs/apps/notes"; cp "$W/c.pem" "$W/certs/apps/notes/fullchain.pem"; cp "$W/k.pem" "$W/certs/apps/notes/privkey.pem"
out=$(docker run --rm -v "$R/nginx.conf:/etc/nginx/nginx.conf:ro" -v "$W/certs:/etc/nginx/certs:ro" -v "$W/conf.d:/etc/nginx/conf.d:ro" \
  -v "$R/apps.placeholder:/etc/nginx/apps.d:ro" "$IMAGE" nginx -t 2>&1)
grep -q 'test is successful' <<<"$out" || { echo "$out"; rm -rf "$W"; echo "FAIL nginx -t: the placeholder app"; exit 1; }
echo "PASS nginx -t: the placeholder app (sign-in without Keycloak)"
# proxied apps through fabric's own code against this image: its test of a set, and the start's fallback (1.8.10.11)
chmod -R a+rX "$W"
python3 "$(dirname "$0")/proxy/nginx_apps_check.py" "$1" "$W" || { rm -rf "$W"; echo "FAIL nginx: proxied apps"; exit 1; }

# --- plain HTTP, served: the page by address and on any name, fabric's services to HTTPS, the CA files everywhere
read -r LAND STEPCA HOSTFQDN DOMAIN < <(python3 -c "
import sys, yaml
v = yaml.safe_load(open(sys.argv[1]))
print(v['hostname_landing'], v['hostname_stepca'], (v['hostname'] + '.' + v['domain']).lower(), v['domain'])
" "$1/vars.yaml")
mkdir -p "$W/www/landing" "$W/www/certs/crl" "$W/www/shared"
echo '<p>landing</p><script>fetch("/certs/ca-certs.json")</script>' > "$W/www/landing/index.html"
echo 'crl' > "$W/www/certs/crl/intermediate.crl"
echo 'body{}' > "$W/www/shared/style.css"
echo 'main{}' > "$W/www/shared/site.css"
for s in 500 502 504; do echo "fabric page $s" > "$W/www/shared/error-$s.html"; done
chmod -R a+rX "$W"
TR=(python3 "$(dirname "$0")/common/test_run.py")      # per-run names and labels (manual 3.1.2.6)
C="$("${TR[@]}" name fabric-nginx-check)-$$"
FAILED=0
cleanup() { "${TR[@]}" remove container "$C" >/dev/null || true; rm -rf "$W"; }   # this run's only
trap cleanup EXIT
docker run -d --name "$C" --label "$("${TR[@]}" label)" -v "$R/nginx.conf:/etc/nginx/nginx.conf:ro" -v "$W/certs:/etc/nginx/certs:ro" \
  -v "$W/conf.d:/etc/nginx/conf.d:ro" -v "$W/www:/srv/www:ro" -v "$R/apps.d:/etc/nginx/apps.d:ro" "$IMAGE" >/dev/null
for _ in $(seq 1 20); do
  docker exec "$C" curl -s -o /dev/null http://127.0.0.1/health && break
  sleep 0.5
done
# get <host> <path> -> "<code> <redirect>" (body to /tmp/body in the container)
get() { docker exec "$C" curl -s -o /tmp/body -w '%{http_code} %{redirect_url}' -H "Host: $1" "http://127.0.0.1$2" || true; }
body() { docker exec "$C" cat /tmp/body 2>/dev/null || true; }
check() {   # check <name> <what was got> <glob pattern it must match>
  # shellcheck disable=SC2053  # the pattern is a glob on purpose
  if [[ $2 == $3 ]]; then echo "PASS $1"; else echo "FAIL $1  -> $2"; FAILED=1; fi
}
r=$(get 192.168.7.53 /info/); b=$(body)
# covers: setting:hostname_landing +
check "http://<host_ip>/info/ serves the landing page" "$r|$b" "200 *|*landing*"
check "http://<host_ip>/info redirects to /info/" "$(get 192.168.7.53 /info)" "301 */info/"
check "http://<host_ip>/ goes to the landing page (/info/), not to HTTPS" "$(get 192.168.7.53 /)" "302 */info/"
check "an alias the admin points here (info renamed) shows the page at /info/" "$(get "welcome.$DOMAIN" /)" \
  "302 http://welcome.$DOMAIN/info/"
check "...its manual link goes to the host's own name over HTTPS" "$(get "welcome.$DOMAIN" /manual/)" \
  "301 https://$HOSTFQDN/manual/"
# covers: setting:hostname_stepca -
check "negative: a fabric service's name (ca.<domain>) still goes to HTTPS, not to the page" "$(get "$STEPCA" /)" \
  "301 https://$STEPCA/"
# covers: setting:hostname_stepca +
r=$(get "$STEPCA" /certs/crl/intermediate.crl); b=$(body)
check "the CRL point certificates name answers on plain HTTP (http://ca.<domain>/certs/crl/, 1.5.1.6)" "$r|$b" "200 *|crl"
for n in "$LAND" "$DOMAIN" "$HOSTFQDN"; do
  r=$(get "$n" /); b=$(body)
  check "$n/ serves the page itself over HTTP (no redirect to info.<domain>)" "$r|$b" "200 *|*landing*"
done
check "the 0.7.0 CRL point (info.<domain>) keeps answering while info points here" \
  "$(get "$LAND" /certs/crl/intermediate.crl)" "200 *"
# the setup site's look the landing and certificate pages share (1.4.2.7): at /shared/ by address and on the landing names
r=$(get 192.168.7.53 /shared/site.css); b=$(body)
check "http://<host_ip>/shared/site.css serves the pages' shared look" "$r|$b" "200 *|main{}"
r=$(get "$LAND" /shared/site.css); b=$(body)
check "the landing names serve /shared/ over HTTP too" "$r|$b" "200 *|main{}"
r=$(get "$LAND" /style.css); b=$(body)
check "the manual viewer's /style.css stays served" "$r|$b" "200 *|body{}"
# covers: setting:hostname_landing -
check "negative: the manual is not served over plain HTTP on the landing names (to HTTPS)" "$(get "$LAND" /manual/)" \
  "301 https://$LAND/manual/"
# proxied apps (1.8.10.3): an app's name on port 80 goes to HTTPS; a disabled one is not served (no file)
check "a proxied app's name on port 80 goes to HTTPS" "$(get "grafana.$DOMAIN" /x?y=1)" "301 https://grafana.$DOMAIN/x?y=1"
check "negative: a disabled app's name is not served as an app (the landing page's, as any other name)" \
  "$(get "old.$DOMAIN" /)" "302 http://old.$DOMAIN/info/"
# no answer from an app, or from the sign-in gate, shows fabric's page with its status (1.4.2.NEW-hosted-pages): here
# neither runs. Its files are open on the app's own name, past the gate; nothing else of the web server's is
app() { docker exec "$C" curl -sk -o /tmp/body -w '%{http_code}' --resolve "$1.$DOMAIN:443:127.0.0.1" "https://$1.$DOMAIN$2" || true; }
r=$(app grafana /); b=$(body)
check "an app whose sign-in gate does not answer: refused with fabric's page" "$r|$b" "500|fabric page 500"
r=$(app wiki /); b=$(body)
check "an app that does not answer: fabric's page" "$r|$b" "50[24]|fabric page 50[24]"
r=$(app grafana /.fabric/site.css); b=$(body)
check "the page's look is served on the app's name without signing in" "$r|$b" "200|main{}"
r=$(app grafana /.fabric/../certs/crl/intermediate.crl); b=$(body)
check "negative: nothing beside the shared files is (the gate still asked)" "$r|$b" "500|fabric page 500"
[ "$FAILED" = 0 ] || { echo "FAIL nginx: served HTTP"; exit 1; }
echo "PASS nginx: served HTTP"
