#!/usr/bin/env python3
"""The API for other products, the whole chain, run inside the sandbox after setup (manual 1.3.3.4.7, decision
2.1.3.10 point 9): a client made by `fabricctl client`, a token Keycloak gives it, and calls through the real nginx
and web control to the real fabric-agent and DC that read the address plan and change it.

  - a client's token reads the plan and lists the routes open to it
  - a change without a grant is refused, saying so; with a grant on the client's group it is made and audited
  - a person's page stays closed to the token; a route not open to clients is refused
  - the client removed: the same token, still running, is refused at once

The client's secret is read from its file and never put on a command line.
  python3 api_door_test.py <vars.yaml>
Prints PASS/FAIL lines.
"""
import http.client
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import urllib.parse

import yaml

V = yaml.safe_load(open(sys.argv[1]))
KIT = os.environ.get("FABRIC_KIT") or os.path.join(os.path.expanduser("~"), "fabric-admin")
ROOT_CA = os.path.join(V["deploy_base_dir"], "stepca", "data", "certs", "root_ca.crt")
MGR, SSO, NGINX = V["hostname_mgr"], V["hostname_keycloak"], V["ip_nginx"]
REALM = V.get("webui_realm") or V["domain"]
SITE = V.get("site_name", "")
NAME, GROUP, GRANT = "e2edoor", "e2e-door-clients", "e2e-door-plan"
SECRET_FILE = f"/root/fabric-clients/{NAME}.secret"
AUDIT = "/opt/fabric/archive/audit.log"          # the install's own folder (common/paths.AUDIT_FILE)
TMP = tempfile.mkdtemp()
FAILED = 0


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {str(detail)[-600:]}"), flush=True)
    return cond


def ctl(*args):
    """fabricctl as root: (exit status, what it printed)."""
    r = subprocess.run(["fabricctl", *args], capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def client_pem():
    """The TLS client certificate the console asks of everyone (2.1.3.10 point 2): the admin's, from the login kit."""
    out = os.path.join(TMP, "tls.pem")
    with open(os.path.join(KIT, "p12-password.txt")) as f:
        password = f.read().strip()
    subprocess.run(["openssl", "pkcs12", "-in", os.path.join(KIT, f"{V['webui_admin_user']}.p12"), "-nodes",
                    "-passin", "stdin", "-out", out], input=password, text=True, check=True, capture_output=True)
    os.chmod(out, 0o600)
    return out


CTX = ssl.create_default_context(cafile=ROOT_CA)
CTX.load_cert_chain(client_pem())
BARE = ssl.create_default_context(cafile=ROOT_CA)


def call(host, method, path, token=None, body=None, form=None, ctx=CTX):
    """One HTTPS request to fabric's proxy for a host name: (status, the JSON answer or the text's start)."""
    conn = http.client.HTTPSConnection(NGINX, 443, timeout=600)
    conn.sock = ctx.wrap_socket(socket.create_connection((NGINX, 443), 30), server_hostname=host)
    headers = {"Host": host}
    data = None
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if body is not None:
        data, headers["Content-Type"] = json.dumps(body), "application/json"
    if form is not None:
        data, headers["Content-Type"] = urllib.parse.urlencode(form), "application/x-www-form-urlencoded"
    conn.request(method, path, body=data, headers=headers)
    resp = conn.getresponse()
    raw = resp.read().decode(errors="replace")
    conn.close()
    try:
        return resp.status, json.loads(raw)
    except ValueError:
        return resp.status, raw[:300]


def api(method, path, token, body=None, ctx=CTX):
    return call(MGR, method, "/api/v1" + path, token, body, ctx=ctx)


def new_token():
    with open(SECRET_FILE) as f:
        secret = f.read().strip()
    st, answer = call(SSO, "POST", f"/realms/{REALM}/protocol/openid-connect/token",
                      form={"grant_type": "client_credentials", "client_id": f"client-{NAME}",
                            "client_secret": secret})
    return answer.get("access_token", "") if st == 200 and isinstance(answer, dict) else "", (st, str(answer)[:200])


def audit_lines():
    with open(AUDIT) as f:
        return [ln for ln in f.read().splitlines() if f"client:{NAME}" in ln]


def free_address():
    """An address of this site's plan that nothing claims: (ip, why none was found)."""
    st, plan = api("GET", f"/networks/{SITE}", TOKEN)
    text = json.dumps(plan)
    for cidr in sorted(set(re.findall(r'"(\d+\.\d+\.\d+\.0/24)"', text))):
        for last in range(240, 200, -1):
            ip = cidr.rsplit(".", 1)[0] + f".{last}"
            if f'"{ip}"' not in text:
                return ip, ""
    return "", (st, text[:400])


for leftover in (("client", "remove", NAME), ("domain", "grant", "remove", GRANT),
                 ("domain", "group", "delete", GROUP)):
    ctl(*leftover)                              # what an earlier, broken run left

check("the site has a name to ask the plan of", bool(SITE), sorted(V)[:40])
# covers: cli:client.add +
code, out = ctl("client", "add", NAME, "--role", "dhcp:read", "--role", "dhcp:write", "--description",
                "the door's test")
check("fabricctl client add: made, its secret in a file root alone reads and not printed",
      code == 0 and os.path.exists(SECRET_FILE) and os.stat(SECRET_FILE).st_mode & 0o777 == 0o600
      and open(SECRET_FILE).read().strip() not in out, out)
TOKEN, why = new_token()
check("Keycloak gives the client a token for its secret, through fabric's proxy", bool(TOKEN), why)

# covers: web:get.api.* +
st, answer = api("GET", "/version", TOKEN)
routes = answer.get("client_routes") if isinstance(answer, dict) else None
check("GET /api/v1/version through nginx, the web control, fabric-agent and the DC: 200, with the routes open to "
      "clients", st == 200 and routes and any("networks" in json.dumps(r) for r in routes), (st, answer))
st, answer = api("GET", f"/networks/{SITE}", TOKEN)
check("GET /api/v1/networks/<site>: 200, the site's plan with its subnets", st == 200
      and re.search(r'"\d+\.\d+\.\d+\.\d+/\d+"', json.dumps(answer)), (st, str(answer)[:300]))

# covers: web:get.api.* web:post.api.* -
st, answer = api("GET", "/zones", TOKEN)
check("refused 403: a route not open to clients", st == 403 and "not open" in str(answer), (st, answer))
st, answer = api("GET", "/version", None)
check("refused 401: no token", st == 401, (st, answer))
st, answer = call(MGR, "GET", "/people", TOKEN)
check("a person's page stays closed to a client's token: sent to sign in",
      st in (302, 303) or "login" in str(answer).lower(), (st, str(answer)[:120]))
try:
    st, answer = api("GET", "/version", TOKEN, ctx=BARE)
except (ssl.SSLError, OSError) as e:
    st, answer = 400, str(e)
check("refused: a call without the TLS client certificate this console asks of everyone", st in (400, 403),
      (st, answer))

IP, why = free_address()
check("an address of the plan nothing claims, to record", bool(IP), why)
ADDRESS = {"ip": IP, "kind": "static", "name": "e2e-door", "notes": "the door's test"}
st, answer = api("POST", f"/networks/{SITE}/addresses", TOKEN, ADDRESS)
check("refused: a change with no grant reaching the client, saying so; nothing recorded",
      st == 400 and "no grant gives you networks plan" in str(answer)
      and f'"{IP}"' not in json.dumps(api("GET", f"/networks/{SITE}", TOKEN)[1]), (st, answer))

steps = [ctl("domain", "group", "create", GROUP), ctl("domain", "group", "members", GROUP, "add", f"client-{NAME}"),
         ctl("domain", "grant", "add", GRANT, "--who", GROUP, "--networks", "plan", "--sites", SITE)]
check("a group holding the client, and a grant giving that group the plan at this site",
      all(code == 0 for code, _ in steps), steps)
code, out = ctl("client", "show", NAME)
check("fabricctl client show: ready, its roles, the group", code == 0 and "ready" in out and GROUP in out, out)

# covers: web:post.api.* +
st, answer = api("POST", f"/networks/{SITE}/addresses", TOKEN, ADDRESS)
st2, plan = api("GET", f"/networks/{SITE}", TOKEN)
check("POST /api/v1/networks/<site>/addresses with the grant: the address is in the plan, read back through the door",
      st == 200 and st2 == 200 and f'"{IP}"' in json.dumps(plan) and "e2e-door" in json.dumps(plan),
      (st, str(answer)[:400]))
code, out = ctl("ipam", "address", "set", IP, "--notes", "seen by root")
check("...and fabricctl on the host finds it in the plan (it changes its notes)", code == 0, out[-400:])
lines = audit_lines()
check("audited: each call of the client one API_CALL line with its status, and the change under the client's name",
      any("API_CALL" in ln and "POST /v1/networks/" in ln and "status=200" in ln for ln in lines)
      and any("API_CALL" in ln and "status=400" in ln for ln in lines)
      and any("API_CALL" not in ln and IP in ln for ln in lines), lines[-8:])
st, answer = api("POST", f"/networks/{SITE}/addresses/{IP}/delete", TOKEN, {})
check("the address removed again through the door", st == 200
      and f'"{IP}"' not in json.dumps(api("GET", f"/networks/{SITE}", TOKEN)[1]), (st, str(answer)[:300]))

# covers: cli:client.remove +
code, out = ctl("client", "remove", NAME)
st, answer = api("GET", "/version", TOKEN)
check("fabricctl client remove: the token it still holds is refused at once (401)", code == 0 and st == 401,
      (code, out, st, answer))
check("...and Keycloak gives it no new one", not new_token()[0] if os.path.exists(SECRET_FILE) else True)
cleanup = [ctl("domain", "grant", "remove", GRANT), ctl("domain", "group", "delete", GROUP)]
check("the grant and the group removed", all(code == 0 for code, _ in cleanup), cleanup)
if os.path.exists(SECRET_FILE):
    os.remove(SECRET_FILE)

print(f"\n{'FAILED' if FAILED else 'all passed'} ({FAILED} failures)")
sys.exit(1 if FAILED else 0)
