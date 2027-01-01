#!/usr/bin/env python3
"""One proxied app's nginx file (proxy/render_app_conf, write_app_files; manual 1.8.10.6, 1.8.10.7, 1.8.10.9): port 80
to HTTPS, the sign-in gate when required, the headers fabric passes, and the custom section with fabric's directives in
each of its locations. nginx's own test of these files runs in tests/nginx_check.sh.

    python3 tests/proxy/render_app_conf_test.py
"""
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))
import jinja2  # noqa: E402
from fabriclib.proxy.normalize_proxied_apps import normalize_proxied_apps  # noqa: E402
from fabriclib.proxy.render_app_conf import render_app_conf  # noqa: E402
from fabriclib.proxy.write_app_files import write_app_files  # noqa: E402

FAILED = 0


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {detail}"))


ENV = jinja2.Environment(loader=jinja2.FileSystemLoader(os.path.join(ROOT, "templates")), trim_blocks=True,
                         lstrip_blocks=True)
V = {"domain": "lab.example", "hostname": "core", "host_ip": "192.168.7.53"}
APPS = normalize_proxied_apps({**V, "proxied_apps": [
    {"name": "grafana", "upstream": {"host": "grafana", "port": 3000}, "sign_in_groups": ["Ops team"],
     "custom": "location /api/ {\n  proxy_read_timeout 60s;\n  proxy_set_header Host grafana.internal;\n}"},
    {"name": "wiki", "upstream": {"host": "192.168.7.20", "port": 8443, "scheme": "https"}, "sign_in": False,
     "websockets": False},
    {"name": "off", "upstream": {"host": "x", "port": 1}, "enabled": False}]})
g, w = render_app_conf(ENV, APPS[0], "lab.example"), render_app_conf(ENV, APPS[1], "lab.example")

check("positive: its name on 80 sends to HTTPS, on 443 with its own certificate",
      "server_name grafana.lab.example;" in g and "return 301 https://$host$request_uri;" in g
      and "ssl_certificate /etc/nginx/certs/apps/grafana/fullchain.pem;" in g)
check("positive: the site's web access rules hold on both servers", g.count("if ($fabric_web_denied) { return 444; }") == 2)
check("positive: the upstream through a variable (a stopped app is a 502, never a failed start)",
      'set $app_upstream "http://grafana:3000";' in g and "proxy_pass $app_upstream;" in g)
check("positive: a stopped app answers within seconds: Docker's answers kept 5 s, a 5 s connect to the app and the gate",
      "resolver 127.0.0.11 valid=5s;" in g and g.count("proxy_connect_timeout 5s;") == 4
      and w.count("proxy_connect_timeout 5s;") == 1, g)
check("positive: the rate limit and body size per app", "rate=10r/s" in g and "burst=50" in g
      and "client_max_body_size 16m;" in g)
check("positive: sign-in required: the gate, allowed groups URL-encoded, the person's name passed",
      "auth_request /oauth2/auth;" in g and "allowed_groups=Ops%20team" in g
      and "proxy_set_header X-Auth-Request-User $app_user;" in g)
check("negative: no sign-in: no gate, and the headers a browser sent are dropped",
      "auth_request" not in w and 'proxy_set_header X-Auth-Request-User "";' in w)
check("positive: an HTTPS upstream is verified against fabric's root and its own name, never off",
      "proxy_ssl_verify on;" in w and "proxy_ssl_name 192.168.7.20;" in w and "verify off" not in w)
check("positive: WebSockets on by default, off when asked", "$fabric_app_connection" in g
      and "$fabric_app_connection" not in w)
api = g[g.index("location /api/ {"):]
check("positive: a custom location proxies to the app with fabric's headers",
      "proxy_pass $app_upstream;" in api and "X-Auth-Request-User $app_user" in api)
check("positive: the custom section's own value wins where it sets one (no directive twice)",
      api.count("proxy_read_timeout") == 1 and "proxy_read_timeout 60s;" in api
      and api.count("proxy_set_header Host ") == 1 and "Host grafana.internal" in api, api)
slow = render_app_conf(ENV, normalize_proxied_apps({**V, "proxied_apps": [
    {"name": "slow", "upstream": {"host": "slow", "port": 80}, "sign_in": False,
     "custom": "location /up/ {\n  proxy_connect_timeout 30s;\n}"}]})[0], "lab.example")
up = slow[slow.index("location /up/ {"):]
check("positive: no answer from the app, or from the gate, shows fabric's page, served on the app's own name past the gate",
      all(f"error_page {s} /.fabric/error-{s}.html;" in t for s in (403, 429, 500, 502, 504) for t in (g, slow))
      and "location ^~ /.fabric/ {\n        auth_request off;\n        alias /srv/www/shared/;" in g, g)
check("negative: the app's own errors are never replaced", "proxy_intercept_errors" not in g + slow)
check("positive: a custom location's own connect timeout replaces fabric's 5 s there (never set twice)",
      up.count("proxy_connect_timeout") == 1 and "proxy_connect_timeout 30s;" in up, up)

# Domain Users by default, and the placeholder without Keycloak (owner, 2026-12-18; 1.8.10.5, 1.8.10.9)
dflt = normalize_proxied_apps({**V, "proxied_apps": [
    {"name": "notes", "upstream": {"host": "notes", "port": 80}, "custom": "location /api/ {\n  proxy_read_timeout 9s;\n}"},
    {"name": "mixed", "upstream": {"host": "mixed", "port": 80}, "sign_in_groups": ["Ops team", "domain users"]}]})
nt, mx = render_app_conf(ENV, dflt[0], "lab.example"), render_app_conf(ENV, dflt[1], "lab.example")
check("positive: no group set is Domain Users, and the gate is asked for no group (every person who signs in)",
      dflt[0]["sign_in_groups"] == ["Domain Users"] and "auth_request /oauth2/auth;" in nt and "allowed_groups" not in nt,
      nt)
check("positive: Domain Users beside another group still lets every person in", "allowed_groups" not in mx, mx)
ph = render_app_conf(ENV, dflt[0], "lab.example", gate=False)
check("negative: sign-in with no gate (no Keycloak): a 503 placeholder saying why, never the app or its custom section",
      'return 503 "notes.lab.example requires sign-in' in ph and "proxy_pass" not in ph and "/api/" not in ph
      and "auth_request" not in ph and "ssl_certificate " in ph, ph)
check("positive: without a gate, an app that does not sign in is served as before",
      render_app_conf(ENV, APPS[1], "lab.example", gate=False) == w)
d2 = tempfile.mkdtemp()
try:
    check("positive: write_app_files passes the gate on: without it the sign-in app is a placeholder",
          "return 503" in write_app_files(ENV, dflt, "lab.example", d2, gate=False)["notes"])
finally:
    shutil.rmtree(d2)

d = tempfile.mkdtemp()
try:
    with open(os.path.join(d, "stale.conf"), "w") as f:
        f.write("old")
    texts = write_app_files(ENV, APPS, "lab.example", d)
    check("positive: one file per enabled app, nothing else (a disabled or removed app has none)",
          sorted(os.listdir(d)) == ["grafana.conf", "wiki.conf"] and sorted(texts) == ["grafana", "wiki"],
          os.listdir(d))
finally:
    shutil.rmtree(d)
print(f"\n{'all passed' if not FAILED else f'{FAILED} failed'}")
sys.exit(1 if FAILED else 0)
