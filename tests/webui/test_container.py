#!/usr/bin/env python3
"""End-to-end test of the web UI container against a mock Keycloak and the
real fabric-agent (Linux, root):
    sudo python3 tests/webui/test_container.py
Builds a throwaway PKI with openssl, starts a TLS mock Keycloak that signs
real RS256 ID tokens, starts fabric-agent from the installed tree and the
web UI image on a unix socket, and drives it the way nginx would (forwarded
client-certificate headers)."""
import base64
import hashlib
import http.client
import html
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import yaml

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[0:0] = [os.path.join(REPO, "src"), REPO, os.path.join(REPO, "tests", "common")]
import test_run as testrun  # noqa: E402
from live_forms import greyed, live_forms  # noqa: E402
from fabriclib.dns_filter.common.lists_version import lists_version  # noqa: E402
from fabriclib.dns_filter.filter_lists import filter_lists  # noqa: E402
from fabriclib.rbac.permissions import BUNDLES  # noqa: E402
from fabriclib.hostaccounts.approve_local_account import approve_local_account  # noqa: E402
from fabriclib.hostaccounts.list_local_admins import list_local_admins  # noqa: E402
from fabriclib.hostaccounts.unapprove_local_account import unapprove_local_account  # noqa: E402


def bundle_roles(bundle, name=None):
    """The roles claim Keycloak issues for a bundle: the composite and its permissions."""
    return [name or bundle] + [f"fabric:{p}" for p in BUNDLES[bundle]]


ADMIN_ROLES = bundle_roles("admin", "fabric-console-admin")
AUDITOR_ROLES = bundle_roles("fabric-auditor")
W = os.environ.get("FABRIC_TEST_OUT", "/tmp/fabric-tests") + "/webui"
# two runs side by side (two worktrees on one machine) each name their own container, network, image and mock Keycloak
# names, the /24 and the stand-in Keycloak's host port are this run's own (manual 3.1.2.6)
NET = testrun.net(8)                                      # the test network's /24, its first three octets
KC_PORT = testrun.port(18443)
CWEBUI, CWNET, IMAGE = testrun.name("cwebui"), testrun.name("cwnet"), "fabric/webui:" + testrun.name("test")
shutil.rmtree(W, ignore_errors=True)
os.makedirs(W)


def sh(cmd, **kw):
    return subprocess.run(cmd, shell=True, check=True, capture_output=True, text=True, cwd=W, **kw).stdout


# ---------------------------------------------------------------- PKI
sh("openssl req -x509 -newkey rsa:2048 -nodes -keyout root.key -out root.crt -days 2 -subj '/O=Test/CN=Test Root CA' "
   "-addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign")


def ca_cert(name, cn, issuer):
    sh(f"openssl req -newkey rsa:2048 -nodes -keyout {name}.key -out {name}.csr -subj '/C=US/O=Test Org/CN={cn}'")
    open(f"{W}/{name}.ext", "w").write("basicConstraints=critical,CA:TRUE,pathlen:1\nkeyUsage=critical,keyCertSign,cRLSign\n")
    sh(f"openssl x509 -req -in {name}.csr -CA {issuer}.crt -CAkey {issuer}.key -CAcreateserial -out {name}.crt -days 2 -extfile {name}.ext")


def leaf(name, cn, issuer, san=None):
    sh(f"openssl req -newkey rsa:2048 -nodes -keyout {name}.key -out {name}.csr -subj '/C=US/O=Test Org/OU=IT/CN={cn}'")
    ext = "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth,clientAuth\n" + (f"subjectAltName=DNS:{san}\n" if san else "")
    open(f"{W}/{name}.ext", "w").write(ext)
    sh(f"openssl x509 -req -in {name}.csr -CA {issuer}.crt -CAkey {issuer}.key -CAcreateserial -out {name}.crt -days 2 -extfile {name}.ext")


ca_cert("int", "Test Intermediate CA", "root")
ca_cert("sub", "Rogue Sub CA", "int")
leaf("sso", "sso.test", "int", san="sso.test")
open(f"{W}/sso-chain.crt", "w").write(open(f"{W}/sso.crt").read() + open(f"{W}/int.crt").read())


def dn(path, which):
    return sh(f"openssl x509 -in {path} -noout -{which} -nameopt RFC2253").split("=", 1)[1].strip()


INT_DN = dn(f"{W}/int.crt", "subject")
SUB_DN = dn(f"{W}/sub.crt", "subject")

# ------------------------------------------------------- mock Keycloak
sh("openssl genrsa -out sign.key 2048")
modulus = int(sh("openssl rsa -in sign.key -noout -modulus").split("=")[1].strip(), 16)


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


JWKS = {"keys": [{"kid": "k1", "kty": "RSA", "alg": "RS256", "use": "sig",
                  "n": b64u(modulus.to_bytes(256, "big")), "e": b64u((65537).to_bytes(3, "big"))}]}
ISSUER = "https://sso.test/realms/test"
CODES = {}          # code -> dict(nonce, challenge, user, roles, tamper)
MOCK = {"user": "alice", "roles": ["fabric-console-admin"], "tamper": None}
REFRESH = {}        # refresh token -> {"user", "roles", "short"}: what a refresh grant returns (roles can be revoked)


def sign_jwt(claims, kid="k1"):
    header = b64u(json.dumps({"alg": "RS256", "kid": kid, "typ": "JWT"}).encode())
    payload = b64u(json.dumps(claims).encode())
    open(f"{W}/tosign", "wb").write(f"{header}.{payload}".encode())
    sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", f"{W}/sign.key", f"{W}/tosign"],
                         capture_output=True, check=True).stdout
    return f"{header}.{payload}.{b64u(sig)}"


class KC(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/realms/test/protocol/openid-connect/certs":
            return self.reply(200, JWKS)
        self.reply(404, {})

    def do_POST(self):
        form = dict(urllib.parse.parse_qsl(self.rfile.read(int(self.headers["Content-Length"])).decode()))
        if self.path != "/realms/test/protocol/openid-connect/token":
            return self.reply(404, {})
        if form.get("grant_type") == "refresh_token":
            r = REFRESH.get(form.get("refresh_token"))
            if not r or form.get("client_secret") != "s3cret" or r["user"] is None:
                return self.reply(400, {"error": "invalid_grant"})
            now = int(time.time())
            return self.reply(200, {"id_token": sign_jwt({
                "iss": ISSUER, "aud": "fabric-webui", "azp": "fabric-webui", "sub": "u1", "iat": now,
                "exp": now + (20 if r["short"] else 300), "preferred_username": r["user"], "roles": r["roles"]}),
                "refresh_token": form["refresh_token"]})
        entry = CODES.pop(form.get("code"), None)
        if not entry or form.get("client_secret") != "s3cret" or form.get("client_id") != "fabric-webui":
            return self.reply(400, {"error": "invalid_grant"})
        if b64u(hashlib.sha256(form["code_verifier"].encode()).digest()) != entry["challenge"]:
            return self.reply(400, {"error": "invalid_grant", "error_description": "PKCE"})
        now = int(time.time())
        claims = {"iss": ISSUER, "aud": "fabric-webui", "azp": "fabric-webui", "sub": "u1", "iat": now, "exp": now + 300,
                  "nonce": entry["nonce"], "preferred_username": entry["user"], "roles": entry["roles"]}
        t = entry["tamper"]
        if t == "nonce":
            claims["nonce"] = "wrong"
        if t == "aud":
            claims["aud"] = "other-client"
        if t == "stale":                 # signed in long ago (step-up for vault changes)
            claims["auth_time"] = now - 3600
        if t == "expired":
            claims["exp"] = now - 600
        if t == "short":                 # expires soon: the next request renews it
            claims["exp"] = now + 20
        token = sign_jwt(claims)
        if t == "sig":
            h, p, s = token.split(".")
            p = b64u(json.dumps({**claims, "roles": ["fabric-console-admin", "x"]}).encode())
            token = f"{h}.{p}.{s}"
        rt = f"rt-{os.urandom(6).hex()}"
        REFRESH[rt] = {"user": entry["user"], "roles": entry["roles"], "short": t == "short"}
        self.reply(200, {"id_token": token, "access_token": "unused", "token_type": "Bearer", "refresh_token": rt})


kc = ThreadingHTTPServer(("0.0.0.0", KC_PORT), KC)
ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
ctx.load_cert_chain(f"{W}/sso-chain.crt", f"{W}/sso.key")
kc.socket = ctx.wrap_socket(kc.socket, server_side=True)
threading.Thread(target=kc.serve_forever, daemon=True).start()

# ------------------------------------------- fabric-agent (host, root)
subprocess.run(["bash", f"{REPO}/packaging/deb/assemble-tree.sh", W], check=True)   # the installed tree
os.makedirs(f"{W}/fabric/config")
# fabric's own services declined on this host (1.2.9.4): every apply the console starts is refused at once, so nothing
# is ever deployed to the machine running the suite, whatever the settings below make possible
open(f"{W}/fabric/config/consent.yaml", "w").write("groups:\n  services: {answer: 'no', changes: []}\n")
open(f"{W}/fabric/VERSION", "w").write("9.9.9\n")
open(f"{W}/fabric/config/vars.yaml", "w").write(
    f"deploy_base_dir: {W}\nhost_ip: 192.168.7.53\nlan_cidr: 192.168.7.0/24\nhostname_landing: info.lan.test\n"
    "hostname_stepca: ca.lan.test\n"
    f"hostname_openbao: vault.lan.test\nip_openbao: {NET}.99\nopenbao_key_dir: {W}/nokeys\nhostname: pi-core\n"
    "service_users: {openbao: {uid: 913, gid: 913}}\n"
    "domain: lan.test\ndns:\n  dynamic_zone_var:\n    zone_authority: true\n    A:\n    - {name: pi-core, ip: 192.168.7.53}\n"
    "    CNAME:\n    - {name: calibre, canonical: nas25-apps}\n    - {name: info, canonical: pi-core}\n"
    "    - {name: ca, canonical: pi-core}\n"
    "ad_domain: ad.lan.test\ndc_name: dc-pi-core\nad_password_policy: {minimum_length: 12, complexity: true, "
    "history: 5, minimum_age_days: 0, maximum_age_days: 0, lockout_threshold: 10, lockout_minutes: 15, "
    "lockout_window_minutes: 15}\n"
)
UID = 912
DEBIAN = subprocess.run([sys.executable, f"{REPO}/tests/image_ref.py", "debian"], capture_output=True, text=True,
                        check=True).stdout.strip()
for d, owner, group, mode in [("agent", 0, UID, 0o750), ("run", UID, 0, 0o750), ("config", 0, UID, 0o750),
                              ("certs", 0, 0, 0o755)]:
    os.makedirs(f"{W}/{d}", exist_ok=True)
    os.chown(f"{W}/{d}", owner, group)
    os.chmod(f"{W}/{d}", mode)
shutil.copy(f"{W}/root.crt", f"{W}/certs/root_ca.crt")
shutil.copy(f"{W}/int.crt", f"{W}/certs/intermediate_ca.crt")
shutil.copytree(f"{W}/certs", f"{W}/stepca/data/certs")      # what the agent's PKI pages read
# the agent's systemctl answers questions but never starts, stops or reloads anything: whatever fabric units the machine
# running the suite has, no change made in the console runs a job or touches a service there
os.makedirs(f"{W}/bin")
REAL_SYSTEMCTL = shutil.which("systemctl") or "/usr/bin/systemctl"
open(f"{W}/bin/systemctl", "w").write(
    "#!/bin/sh\n"
    "for a in \"$@\"; do case $a in start|stop|restart|reload|reload-or-restart|try-restart|enable|disable|"
    "daemon-reload) echo \"Unit not started: the webui suite's agent changes nothing on this machine.\" >&2; "
    "exit 5;; esac; done\n"
    f"exec {REAL_SYSTEMCTL} \"$@\"\n")
os.chmod(f"{W}/bin/systemctl", 0o755)
# its log goes to a file: a pipe nobody reads fills (64 KiB) and then every request that logs hangs the agent
AGENT_LOG = open(f"{W}/agent.log", "w")
agent = subprocess.Popen([sys.executable, f"{W}/fabric/lib/agent/server.py", "--socket", f"{W}/agent/agent.sock",
                          "--socket-gid", str(UID), "--allow-uid", str(UID)],
                         stdout=AGENT_LOG, stderr=subprocess.STDOUT, text=True,
                         env={**os.environ, "PATH": f"{W}/bin:" + os.environ.get("PATH", "/usr/bin:/bin")})

# ------------------------------------------- webui container (uid 912)
testrun.remove("container", CWEBUI)                     # this run's only
testrun.create_network(CWNET, f"{NET}.0/24", f"{NET}.1")
cfg = {"socket": "/run/webui/web.sock", "socket_gid": 0, "agent_socket": "/agent/agent.sock",
       "public_url": "https://mgr.test", "ca_file": "/certs/root_ca.crt", "intermediate_ca": "/certs/intermediate_ca.crt",
       "admin_role": "fabric-console-admin", "session_idle": 900, "session_max": 28800,
       "keycloak": {"ip": f"{NET}.1", "port": KC_PORT, "hostname": "sso.test", "realm": "test",
                    "client_id": "fabric-webui", "client_secret": "s3cret"}}
json.dump(cfg, open(f"{W}/config/webui.json", "w"))
os.makedirs(f"{W}/webui/config")                 # where fabric-agent reads the Keycloak settings it verifies against
json.dump(cfg, open(f"{W}/webui/config/webui.json", "w"))
os.chown(f"{W}/config/webui.json", UID, UID)
os.chmod(f"{W}/config/webui.json", 0o400)
os.makedirs(f"{W}/build")
sh(f"cp -a {W}/fabric/jinja/webui/build/. {W}/build/ && cp -a {W}/fabric/lib/webui {W}/build/app")
sh(f"docker build -q --build-arg BASE_IMAGE={DEBIAN} --build-arg WEBUI_UID={UID} --build-arg WEBUI_GID={UID} -t {IMAGE} {W}/build >/dev/null")
sh(f"docker run -d --name {CWEBUI} --label {testrun.LABEL} --network {CWNET} --ip {NET}.80 --user {UID}:{UID} --group-add 0 "
   f"--read-only --security-opt no-new-privileges:true --cap-drop ALL --tmpfs /tmp:noexec,nosuid,size=16m "
   f"-v {W}/config:/config:ro -v {W}/certs:/certs:ro -v {W}/run:/run/webui -v {W}/agent:/agent:ro "
   f"{IMAGE} >/dev/null")
for _ in range(100):
    if os.path.exists(f"{W}/run/web.sock"):
        break
    time.sleep(0.2)
os.symlink(f"{W}/run/web.sock", f"{W}/web.sock")


class UConn(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.connect(f"{W}/web.sock")


ALICE = {"X-SSL-Client-Verify": "SUCCESS", "X-SSL-Client-S-DN": "CN=alice,OU=IT,O=Test Org,C=US",
         "X-SSL-Client-I-DN": INT_DN, "X-SSL-Client-Fingerprint": "aa" * 20}


def req(method, path, headers=None, body=None, cookie=None):
    h = dict(headers or {})
    if cookie:
        h["Cookie"] = cookie
    if body is not None:
        body = urllib.parse.urlencode(body)
        h["Content-Type"] = "application/x-www-form-urlencoded"
    c = UConn("x")
    c.request(method, path, body=body, headers=h)
    r = c.getresponse()
    data = r.read().decode()
    hd = dict(r.getheaders())
    if method == "POST":
        _said(r.status, hd, h)
    return r.status, hd, r.getheader("Set-Cookie") or "", data


def _said(status, hd, headers):
    """After a form's 303, the message the page it goes to shows (the server keeps it in the session, 1.8.6.3),
    appended to hd["Location"] as msg= or err= (URL-encoded), so a check reads a form's outcome in one place. Only a
    page of this console is followed, never /login, Keycloak or the Overview (whose first view opens the wizard)."""
    loc = hd.get("Location", "")
    if status != 303 or not loc.startswith("/") or loc.startswith(("/login", "//")) or loc == "/":
        return
    get = {k: v for k, v in headers.items() if k not in ("Content-Type", "Origin")}
    c = UConn("x")
    c.request("GET", loc, headers=get)
    page = c.getresponse().read().decode()
    m = re.search(r'<p class="flash (ok|bad)" role="(?:status|alert)">(.*?)</p>', page, re.S)
    if m:
        kind = "msg" if m.group(1) == "ok" else "err"
        path, _, frag = loc.partition("#")         # the place on the page (#...) stays last, as a browser keeps it
        hd["Location"] = path + ("&" if "?" in path else "?") + urllib.parse.urlencode(
            {kind: html.unescape(m.group(2))}) + (f"#{frag}" if frag else "")


def req_upload(path, headers, fields, files, cookie):
    """multipart/form-data POST, as a browser sends a form with a file input."""
    boundary = "----fabrictest" + os.urandom(8).hex()
    out = b""
    for k, v in fields.items():
        out += f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode()
    for k, (fname, data) in files.items():
        out += (f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"; filename="{fname}"\r\n'
                f"Content-Type: application/octet-stream\r\n\r\n").encode() + data + b"\r\n"
    out += f"--{boundary}--\r\n".encode()
    c = UConn("x")
    c.request("POST", path, body=out, headers={**headers, "Cookie": cookie,
                                               "Content-Type": f"multipart/form-data; boundary={boundary}"})
    r = c.getresponse()
    hd, data = dict(r.getheaders()), r.read().decode()
    _said(r.status, hd, {**headers, "Cookie": cookie})
    return r.status, hd, data


def cookie_csrf(session_cookie):
    """The session's CSRF token, from the sign-out form every page has."""
    body = req("GET", "/", ALICE, cookie=session_cookie)[3]
    return body.split('name="csrf" value="')[1].split('"')[0]


def cookie_val(set_cookie, name):
    for part in set_cookie.split(", "):
        if part.startswith(name + "="):
            return part.split(";")[0]
    return ""


results = []


def check(name, cond, detail=""):
    results.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {detail}"))


def login(cert=ALICE, user="alice", roles=tuple(ADMIN_ROLES), tamper=None, callback_cert=None, next_path=None):
    st, hd, sc, _ = req("GET", "/login" + (f"?next={urllib.parse.quote(next_path)}" if next_path else ""), cert)
    loc = urllib.parse.urlparse(hd.get("Location", ""))
    q = dict(urllib.parse.parse_qsl(loc.query))
    code = os.urandom(8).hex()
    CODES[code] = {"nonce": q.get("nonce"), "challenge": q.get("code_challenge"), "user": user,
                   "roles": list(roles), "tamper": tamper}
    lc = cookie_val(sc, "__Host-webui-login")
    return req("GET", f"/oidc/callback?code={code}&state={q.get('state')}", callback_cert or cert, cookie=lc), q, hd


# ---------------------------------------------------------------- tests
st, *_ = req("GET", "/")
# covers: web:get.home -
check("no client cert -> 403", st == 403, st)
st, *_ = req("GET", "/", {**ALICE, "X-SSL-Client-Verify": "FAILED:unable to verify"})
check("unverified cert -> 403", st == 403, st)
st, *_ = req("GET", "/", {**ALICE, "X-SSL-Client-I-DN": SUB_DN})
check("cert from subordinate CA -> 403", st == 403, st)
st, hd, *_ = req("GET", "/", ALICE)
check("valid cert, no session -> redirect to /login", st == 303 and hd.get("Location") == "/login", (st, hd))

st, hd, sc, _ = req("GET", "/login", ALICE)
q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(hd["Location"]).query))
check("login redirects to Keycloak auth endpoint",
      hd["Location"].startswith(ISSUER + "/protocol/openid-connect/auth?"), hd["Location"])
check("login uses PKCE S256 + state + nonce + exact redirect_uri",
      q.get("code_challenge_method") == "S256" and q.get("state") and q.get("nonce")
      and q.get("redirect_uri") == "https://mgr.test/oidc/callback", q)
check("login cookie is __Host-, Secure, HttpOnly", "__Host-webui-login=" in sc and "Secure" in sc and "HttpOnly" in sc, sc)

(st, hd, sc, body), _, _ = login(user="bob")
check("Keycloak user != cert CN -> 403", st == 403, st)
(st, hd, sc, body), _, _ = login(roles=("offline_access", "fabric-console-admin"))
check("a person with no fabric permission signs in (a bundle name alone grants nothing): My account only "
      "(2.1.8.11), audited as such", st == 200 and "no fabric role: My account only"
      in open(f"{W}/fabric/archive/audit.log").read(), (st, body[:200]))
plain = cookie_val(sc, "__Host-webui")
PLAINH = {**ALICE, "Origin": "https://mgr.test"}     # a form's headers
pcsrf = req("GET", "/account", ALICE, cookie=plain)[3].split('name="csrf" value="')[1].split('"')[0]
st, hd, *_ = req("GET", "/", ALICE, cookie=plain)
check("...the Overview is not theirs: / goes to My account", st == 303 and hd.get("Location") == "/account",
      (st, hd.get("Location")))
st, _, _, body = req("GET", "/account", ALICE, cookie=plain)
# covers: web:get.account +
check("...My account: the password form and the sign-in factors' link to Keycloak's own page; their details "
      "refused by fabric-agent without a DC, said on the page; the navigation holds My account alone",
      st == 200 and 'action="/account/password"' in body and "/realms/" in body and "account-security/signing-in"
      in body and "could not be read" in body and re.findall(
          r'<li class="entry[^"]*"><a href="[^"]+"[^>]*>(?:<svg.*?</svg>)?([^<]+)', body) == ["My account"], body[-2500:])
st, _, _, body = req("GET", "/account/groups", ALICE, cookie=plain)
# covers: web:get.account.groups +
check("...Groups I manage: the page, the DC's refusal said on it", st == 200 and "Groups I manage" in body
      and "could not be read" in body, body[-1500:])
st, _, _, body = req("GET", "/theme", ALICE, cookie=plain)
# covers: web:get.theme agent:get.themes +
check("...Theme: open to everyone; no Postgres here, so the shipped colours, and the page says the saved ones cannot "
      "be read (1.8.6.16)", st == 200 and "cannot be read now" in body and "/static/favicon.svg" in body, body[:900])
st, hd, _, body = req("GET", "/theme", ALICE)
# covers: web:get.theme -
check("...and refused to who has not signed in: sent to the sign-in, nothing of the page", st == 303
      and hd.get("Location", "").startswith("/login") and "Start from a palette" not in body, (st, hd.get("Location")))
for form, why in (({"do": "save", "name": "x"}, "fabric's database"),
                  ({"do": "save", "name": "x", "for": "site"}, "Only Directory Administrators")):
    st, hd, *_ = req("POST", "/theme/change", PLAINH, {"csrf": pcsrf, **form}, cookie=plain)
    # covers: web:post.theme.change agent:post.themes.save -
    check(f"...a theme not saved says so ({why})", st == 303
          and why in urllib.parse.unquote_plus(hd.get("Location", "")), (st, hd.get("Location")))
for path in ("/dns/zones", "/overview/doctor", "/changes/people"):
    st, *_ = req("GET", path, ALICE, cookie=plain)
    check(f"...refused: {path} (403: the page's permission, checked by the console and by fabric-agent)",
          st == 403, st)
for form, why in (({"current": "x", "new": "abcdefgh1", "again": "other"}, "repeat differ"),
                  ({"current": "", "new": "abcdefgh1", "again": "abcdefgh1"}, "Type your current password")):
    st, hd, *_ = req("POST", "/account/password", PLAINH, {"csrf": pcsrf, **form}, cookie=plain)
    # covers: web:post.account.password -
    check(f"...their password refused by the console ({why}) before it reaches fabric-agent; no password in the "
          "address", why in urllib.parse.unquote_plus(hd.get("Location", "")) and "abcdefgh1" not in
          hd.get("Location", "").split("?", 1)[0], hd.get("Location"))
st, hd, *_ = req("POST", "/account/password", PLAINH, {"csrf": pcsrf, "current": "x", "new": "abcdefgh1",
                                                        "again": "abcdefgh1"}, cookie=plain)
check("...a change that reaches fabric-agent: refused without a DC to bind as them (fail closed), said",
      "/account" in hd.get("Location", "") and "err=" in hd.get("Location", ""), hd.get("Location"))
st, hd, *_ = req("POST", "/account/groups/lab/members", PLAINH, {"csrf": pcsrf, "action": "add",
                                                                  "member": "sam"}, cookie=plain)
# covers: web:post.account.groups.*.members -
check("...a managed group's member change: not held without a DC to read the group (fail closed), said",
      "no domain controller set up" in urllib.parse.unquote_plus(hd.get("Location", "")),
      hd.get("Location"))
for path in ("/account", "/account/groups"):
    st, hd, *_ = req("GET", path, ALICE)
    # covers: web:get.account web:get.account.groups -
    check(f"refused: {path} without a session (to the sign-in)", st == 303 and hd.get("Location", "").startswith(
        "/login"), (st, hd.get("Location")))
for t in ("nonce", "aud", "expired", "sig"):
    (st, *_), _, _ = login(tamper=t)
    check(f"ID token with bad {t} -> 401", st == 401, st)
BOB_CERT = {**ALICE, "X-SSL-Client-Fingerprint": "bb" * 20}
(st, *_), _, _ = login(callback_cert=BOB_CERT)
check("callback presented with a different cert -> 400", st == 400, st)
st, *_ = req("GET", "/oidc/callback?code=x&state=forged", ALICE)
check("forged state -> 400", st == 400, st)

(st, hd, sc, body), _, _ = login()
session = cookie_val(sc, "__Host-webui")
check("valid login -> session cookie (Strict)", st == 200 and session and "SameSite=Strict" in sc, (st, sc))
check("security headers present", "default-src 'none'" in hd.get("Content-Security-Policy", "")
      and hd.get("X-Frame-Options") == "DENY" and hd.get("Cache-Control") == "no-store", hd)

# the setup wizard (manual 1.8.5.3): until it is applied once or dismissed, the first Overview of each sign-in of an
# admin opens it; this install's admin dismisses it, as a real one would, and the console's other pages follow
st, hd, sc, body = req("GET", "/", ALICE, cookie=session)
# covers: web:get.settings agent:get.settings +
check("setup wizard: a fresh install's first Overview of a sign-in is sent to Settings (303)",
      st == 303 and hd.get("Location") == "/settings", (st, hd.get("Location")))
st, hd, sc, body = req("GET", "/settings", ALICE, cookie=session)
check("setup wizard: its first step through the real agent, the console-only settings read only, Dismiss",
      st == 200 and "Optional parts" in body and "pi-core" in body and 'action="/settings/dismiss"' in body,
      (st, body[:400]))
wcsrf = body.split('name="csrf" value="')[1].split('"')[0]
st, hd, sc, body = req("GET", "/", ALICE, cookie=session)
check("setup wizard: once per sign-in; then the Overview, with Finish setting up",
      st == 200 and "Finish setting up" in body, st)
# covers: web:post.settings.dismiss agent:post.settings.dismiss +
st, hd, *_ = req("POST", "/settings/dismiss", {**ALICE, "Origin": "https://mgr.test"}, {"csrf": wcsrf}, cookie=session)
check("setup wizard: Dismiss -> recorded beside the settings, back to the Overview, audited",
      st == 303 and hd.get("Location") == "/" and os.path.exists(f"{W}/fabric/config/settings-wizard.json")
      and "SETTINGS_DISMISS" in open(f"{W}/fabric/archive/audit.log").read(), (st, hd.get("Location")))
(st, hd, sc, body), _, _ = login()
session = cookie_val(sc, "__Host-webui")
st, hd, sc, body = req("GET", "/", ALICE, cookie=session)
check("setup wizard dismissed: a new sign-in's Overview is the Overview, no Finish setting up",
      st == 200 and "Finish setting up" not in body, st)
st, hd, sc, body = req("GET", "/", ALICE, cookie=session)
# covers: web:get.home agent:get.services +
check("overview tab renders service health", st == 200 and "Overview" in body and "services healthy" in body, st)
# covers: agent:get.host-changes +
check("overview: the host changes through the agent (this test install declined fabric's services, never asked the rest)",
      "Host changes" in body and ">declined<" in body and ">not asked<" in body, body[-600:])
# the break-glass reminder (2.1.6.69): while fabric-admin's password file is on the host, every page of an
# administrator's sign-in says to store it and delete it; Overview's are kept (2.1.8.48); its removal is audited once
GLASS = f"{W}/home-ea/fabric-admin/fabric-admin-password.txt"
os.makedirs(os.path.dirname(GLASS), exist_ok=True)
open(GLASS, "w").write("a test stand-in, no password\n")
json.dump({"path": GLASS, "login": "ea", "written": "now", "by": "setup"}, open(f"{W}/fabric/config/break-glass.json", "w"))
(st, hd, sc, body), _, _ = login()
session = cookie_val(sc, "__Host-webui")
st, hd, sc, body = req("GET", "/kea", ALICE, cookie=session)
# covers: agent:get.reminders +
check("break glass: with its file on the host, a new sign-in's pages carry the reminder in the top bar, naming the file",
      st == 200 and "Reminder:" in body and "fabric-admin-password.txt" in body and "delete the file" in body,
      (st, body[:600]))
st, hd, sc, body = req("GET", "/", ALICE, cookie=session)
kcsrf = body.split('name="csrf" value="')[1].split('"')[0]
# covers: web:post.kept.refresh agent:post.kept.refresh +
st, hd, *_ = req("POST", "/kept/refresh", {**ALICE, "Origin": "https://mgr.test"},
                 {"csrf": kcsrf, "read": "overview", "back": "/"}, cookie=session)
st2, _, _, body = req("GET", "/", ALICE, cookie=session)
check("break glass: the Overview's Refresh reads it now, and the Overview names the file (kept with the rest, 2.1.8.48)",
      st == 303 and hd.get("Location") == "/" and st2 == 200 and "fabric-admin-password.txt" in body, (st, body[:600]))
os.remove(GLASS)
st, hd, sc, body = req("GET", "/", ALICE, cookie=session)
check("break glass: the file deleted, the kept Overview still names it until its next refresh (2.1.8.48)",
      st == 200 and "fabric-admin-password.txt" in body and "Updated " in body, (st, body[:400]))
# covers: web:post.kept.refresh agent:post.kept.refresh -
st, hd, *_ = req("POST", "/kept/refresh", {**ALICE, "Origin": "https://mgr.test"},
                 {"csrf": kcsrf, "read": "overview", "back": "/"}, cookie=session)
st2, _, _, body = req("GET", "/", ALICE, cookie=session)
check("negative: Refresh again too soon is refused, saying when, and the Overview is left as kept",
      st == 303 and "it can run again in" in body and "fabric-admin-password.txt" in body, (st, body[:600]))
# once the class's lower limit has passed (1.8.9.4), Refresh drops it at once, without waiting for the refresher
for _ in range(70):
    time.sleep(1)
    st, hd, *_ = req("POST", "/kept/refresh", {**ALICE, "Origin": "https://mgr.test"},
                     {"csrf": kcsrf, "read": "overview", "back": "/"}, cookie=session)
    st2, _, _, body = req("GET", "/", ALICE, cookie=session)
    if "fabric-admin-password.txt" not in body:
        break
check("break glass: a later Refresh, the Overview shows no reminder", st2 == 200
      and "fabric-admin-password.txt" not in body, (st2, body[:400]))
check("break glass: the removal is audited once by the next read, the record dropped",
      open(f"{W}/fabric/archive/audit.log").read().count("BREAK_GLASS_FILE_REMOVED") == 1
      and not os.path.exists(f"{W}/fabric/config/break-glass.json"))
st, hd, sc, body = req("GET", "/kea", ALICE, cookie=session)
check("...and the other pages follow (the session's reminders replaced)",
      st == 200 and "fabric-admin-password.txt" not in body, st)
# the local administrator accounts (2.1.6.78): this machine's own (read as root by the transient unit, never changed)
# are reminded of on Overview until approved; approved in this test install's record only, then withdrawn
LOCAL = list_local_admins(f"{W}/fabric/config")
st, hd, sc, body = req("GET", "/", ALICE, cookie=session)
check("local accounts: every local root or administrator account of the host (here: "
      f"{', '.join(r['name'] for r in LOCAL) or 'none'}) is reminded of on Overview, naming how to approve it",
      st == 200 and all(f"the local account {r['name']} (" in html.unescape(body) for r in LOCAL)
      and ("fabricctl host accounts approve" in body) == bool(LOCAL), (st, body[:600]))
for r in LOCAL:
    approve_local_account(f"{W}/fabric/config", r["name"], "tester", audit=lambda *a: None)
st, hd, sc, body = req("GET", "/", ALICE, cookie=session)
check("...approved (for the Enterprise Admin), they are reminded of no more",
      st == 200 and "fabricctl host accounts approve" not in body, (st, body[:600]))
for r in LOCAL:
    unapprove_local_account(f"{W}/fabric/config", r["name"], "tester", audit=lambda *a: None)
st, hd, sc, body = req("GET", "/kea", ALICE, cookie=session)
# covers: web:get.kea agent:get.dhcp +
check("Kea tab: DHCP off on this host, a form to turn it on (interface, subnet, pool) naming the firewall change",
      st == 200 and "DHCP is off" in body and 'action="/kea/on"' in body and 'name="interface"' in body
      and "67/udp" in body, (st, body[:300]))
st, hd, sc, body = req("GET", "/8021x", ALICE, cookie=session)
# covers: web:get.8021x agent:get.radius +
check("FreeRADIUS tab: 802.1X off on this host, how to turn it on",
      st == 200 and "802.1X is off" in body and "install_freeradius" in body
      and '<a href="/8021x" class="active" aria-current="page">' in body,
      (st, body[:300]))
st, hd, sc, body = req("GET", "/", ALICE, cookie=session)
# covers: agent:get.version +
check("the top bar shows the real version, host and domain (fabric-agent's version route)",
      '<span class="version muted">fabricctl 9.9.9</span>' in body and "pi-core · lan.test" in body, body[:900])
st, hd, sc, body = req("GET", "/dns/zones?zone=dynamic_zone_var", ALICE, cookie=session)
# covers: web:get.dns.zones agent:get.zones.* +
check("BIND9 tab shows the zone's records and CNAME targets", st == 200 and "nas25-apps" in body and "192.168.7.53" in body, body[:500])
csrf = body.split('name="csrf" value="')[1].split('"')[0]
check("A record shows its automatic PTR", "53.7.168.192.in-addr.arpa" in body, body[:300])
st, hd, sc, body = req("GET", "/dns/zones?view=reverse", ALICE, cookie=session)
# covers: agent:get.reverse-zones +
check("reverse zones section lists generated PTRs", st == 200 and "7.168.192.in-addr.arpa" in body
      and "pi-core.lan.test." in body, body[:300])

st, hd, sc, body = req("GET", "/", BOB_CERT, cookie=session)
check("session cookie replayed with another cert -> redirect to login", st == 303, st)
st, hd, sc, body = req("GET", "/", ALICE, cookie=session)
check("...and that session is now destroyed", st == 303, st)

(st, hd, sc, body), _, _ = login()
session = cookie_val(sc, "__Host-webui")
st, hd, sc, body = req("GET", "/dns/zones?zone=dynamic_zone_var", ALICE, cookie=session)
csrf = body.split('name="csrf" value="')[1].split('"')[0]
# a browser sends its form posts' Origin only under a referrer policy that allows it to the same site: no-referrer
# makes it "Origin: null", which the CSRF check refuses, so every button failed in rc.2 (2.3.1.13 finding 9)
check("pages send Referrer-Policy: same-origin (the browser then sends the real Origin on its own form posts)",
      hd.get("Referrer-Policy") == "same-origin", hd.get("Referrer-Policy"))
st, *_ = req("POST", "/bind9/zone/dynamic_zone_var/add", {**ALICE, "Origin": "null"},
             {"csrf": csrf, "type": "CNAME", "name": "nullorigin", "target": "nas25-apps"}, cookie=session)
check("...and a post that arrives with Origin: null is still refused (what no-referrer made browsers send)",
      st == 403, st)
POSTH = {**ALICE, "Origin": "https://mgr.test"}
def newest_failed(review):
    """Whether the Review's newest apply (the queue is newest first) has a failed row. The reason is shown as the
    change gave it, with no "failed:" of the store's (2.3.8.3.27), so the row's light says it."""
    parts = review.split('<h3 class="small">')
    return len(parts) > 1 and 'aria-label="failed"' in parts[1]


APPLY_SAID = None


def applied(page, cookie):
    """Apply a page's pending changes (manual 1.8.6.5) and wait for the job: the page's Review once it stopped."""
    global APPLY_SAID
    APPLY_SAID = req("POST", f"/changes/{page}/apply", POSTH, {"csrf": cookie_csrf(cookie)}, cookie=cookie)[:2]
    body = ""
    for _ in range(600):
        body = req("GET", f"/changes/{page}", ALICE, cookie=cookie)[3]
        if 'http-equiv="refresh" content="2"' not in body:       # its own reload, not the session's end
            break
        time.sleep(0.2)
    return html.unescape(body)


def dns_change(path, form):
    """A DNS change held for DNS' Apply (2.1.8.18), then that Apply (2.1.8.24), anything left discarded: (status, the
    hold's Location unquoted, the Review after the Apply; "" when nothing was held)."""
    st, hd, *_ = req("POST", path, POSTH, {"csrf": csrf, **form}, cookie=session)
    loc = urllib.parse.unquote_plus(hd.get("Location", ""))
    review = applied("zones", session) if "Waiting for Apply" in loc else ""
    req("POST", "/changes/zones/discard", POSTH, {"csrf": csrf}, cookie=session)
    return st, loc, review


add = {"csrf": csrf, "type": "CNAME", "name": "shelfmark", "target": "nas25-apps"}
st, *_ = req("POST", "/bind9/zone/dynamic_zone_var/add", ALICE, dict(add), cookie=session)
# covers: web:post.bind9.zone.*.add -
check("POST without Origin -> 403", st == 403, st)
st, *_ = req("POST", "/bind9/zone/dynamic_zone_var/add", POSTH, {**add, "csrf": "nope"}, cookie=session)
check("POST with bad CSRF -> 403", st == 403, st)
st, *_ = req("POST", "/bind9/zone/dynamic_zone_var/add", {**POSTH, "Origin": "https://evil.test"}, dict(add), cookie=session)
check("POST from foreign origin -> 403", st == 403, st)
st, hd, *_ = req("POST", "/bind9/zone/dynamic_zone_var/add", POSTH, dict(add), cookie=session)
# covers: web:post.bind9.zone.*.add agent:post.zones.*.records +
check("add CNAME -> held by the real agent for DNS' Apply (2.1.8.18), vars.yaml not changed yet", st == 303
      and "Waiting for Apply: Add CNAME record shelfmark" in urllib.parse.unquote_plus(hd.get("Location", ""))
      and "shelfmark" not in open(f"{W}/fabric/config/vars.yaml").read(), (st, hd.get("Location")))
done = applied("zones", session)
check("...DNS' Apply: the record saved to vars.yaml; its BIND-only deploy (2.1.8.24) refused here, said (this suite "
      "runs no BIND)", "shelfmark" in open(f"{W}/fabric/config/vars.yaml").read()
      and "Publish to BIND and the landing page" in done and newest_failed(done), done[-1500:])
req("POST", "/changes/zones/discard", POSTH, {"csrf": csrf}, cookie=session)
vt = open(f"{W}/fabric/config/vars.yaml").read()
st, loc, done = dns_change("/bind9/zone/dynamic_zone_var/add", {"type": "A", "name": "bad name;rm", "ip": "1.2.3.4"})
# covers: web:post.bind9.zone.*.add agent:post.zones.*.records -
check("invalid record name refused at Apply, said, vars.yaml unchanged", newest_failed(done)
      and open(f"{W}/fabric/config/vars.yaml").read() == vt, done[-1500:])
st, loc, done = dns_change("/bind9/zone/dynamic_zone_var/add", {"type": "TXT", "name": "x",
                                                                "text": 'a"\n$INCLUDE /etc/shadow'})
check("zone-file injection via TXT refused at Apply, vars.yaml unchanged", newest_failed(done)
      and "INCLUDE" not in open(f"{W}/fabric/config/vars.yaml").read(), done[-1500:])
# zones (manual 1.4.1.3) through the real agent and fabriclib: refusals here (no BIND runs in this suite, so a valid
# name is refused too and rolled back); the zone served by BIND is tests/zones/run.py's
check("BIND9 tab: Add zone in the actions bar, its form on its own page (the site's own zone has no Remove)",
      'href="/dns/zones?view=new"' in body and "/bind9/zones/dynamic_zone_var/remove" not in body
      and 'action="/bind9/zones/new"' in req("GET", "/dns/zones?view=new", ALICE, cookie=session)[3], body[:300])
for form, why in (({"name": "shop.example.com"}, "Hide the public name"), ({"name": "lan.test"}, "site's own domain"),
                  ({"name": "home.lan"}, "not added")):
    st, loc, done = dns_change("/bind9/zones/new", form)
    check(f"New zone held, refused at Apply ({why}): said on the Review, vars.yaml unchanged",
          "Waiting for Apply: Add zone" in loc and why in done
          and "home.lan" not in open(f"{W}/fabric/config/vars.yaml").read()
          and "shop.example.com" not in open(f"{W}/fabric/config/vars.yaml").read(), (loc, done[-1500:]))
st, loc, done = dns_change("/bind9/zones/dynamic_zone_var/remove", {"confirm": "lan.test"})
check("Remove zone refused at Apply for the site's own zone, saying why", "cannot be removed" in done, done[-1500:])
# DHCP on and off from the console (manual 1.10.3.5): refusals here, the real turn-on in the lab suite
for form, why, label in (({}, "give the interface, the subnet and a pool", "no settings and no first subnet"),
                         ({"interface": "eth9", "subnet": "10.20.0.0/24", "pool": "10.20.0.100 - 10.20.0.199"},
                          "no interface 'eth9'", "an interface this host does not have")):
    st, hd, *_ = req("POST", "/kea/on", POSTH, {"csrf": csrf, **form}, cookie=session)
    loc = urllib.parse.unquote_plus(hd.get("Location", ""))
    # covers: web:post.kea.on agent:post.dhcp.on -
    check(f"turn DHCP on refused: {label} (said why, nothing saved)",
          st == 303 and why in loc and "install_kea: true" not in open(f"{W}/fabric/config/vars.yaml").read(), loc)
st, hd, *_ = req("POST", "/kea/off", POSTH, {"csrf": csrf}, cookie=session)
# covers: web:post.kea.off agent:post.dhcp.off -
check("turn DHCP off when it is off: refused, saying so", "already off" in urllib.parse.unquote_plus(
    hd.get("Location", "")), hd)
st, hd, sc, body = req("GET", "/dns/zones?zone=dynamic_zone_var", ALICE, cookie=session)
picked = re.search(r'<form id="del-CNAME-(\d+)" [^>]*>(?:(?!</form>).)*name="name" value="shelfmark"', body, re.S)
idx = picked.group(1) if picked else "-1"
check("the zone's records listed with no form in a cell; shelfmark's row has its pencil and its bin (2.1.4.15)",
      picked is not None and 'method="post"' not in body.split('<table class="list')[1].split("</table>")[0]
      and f'edit=CNAME-{idx}"' in body and f'form="del-CNAME-{idx}"' in body
      and 'aria-label="Delete shelfmark CNAME"' in body, body[-1500:])
body = req("GET", f"/dns/zones?zone=dynamic_zone_var&edit=CNAME-{idx}", ALICE, cookie=session)[3]
check("...its pencil opens the row in place: its name and value as inputs, Save and Cancel, the old name kept",
      'id="rec-edit"' in body and 'name="old_name" value="shelfmark"' in body
      and 'form="rec-edit" name="value" value="nas25-apps"' in body and ">Cancel<" in body, body[-1500:])
upd = {"type": "CNAME", "index": idx, "old_name": "shelfmark", "name": "shelfmark"}
st, loc, done = dns_change("/bind9/zone/dynamic_zone_var/update", {**upd, "value": "nas26-apps"})
_cn = yaml.safe_load(open(f"{W}/fabric/config/vars.yaml"))["dns"]["dynamic_zone_var"].get("CNAME") or []
# covers: web:post.bind9.zone.*.update agent:post.zones.*.records.update +
check("edit CNAME -> held, then replaced in place at Apply (one record, its new target)",
      "Waiting for Apply: Change CNAME record shelfmark" in loc and {"name": "shelfmark", "canonical": "nas26-apps"}
      in _cn and not any(r.get("canonical") == "nas25-apps" and r.get("name") == "shelfmark" for r in _cn),
      (loc, done[-1500:]))
vt = open(f"{W}/fabric/config/vars.yaml").read()
# covers: web:post.bind9.zone.*.update agent:post.zones.*.records.update -
for form, why, label in (({**upd, "old_name": "wrong-name", "value": "x"}, "record changed", "a stale row"),
                         ({**upd, "value": "bad target;rm"}, "invalid CNAME target", "an invalid value"),
                         ({**upd, "value": "nas26-apps"}, "nothing to change", "the record as it is"),
                         ({"type": "CNAME", "index": str([r.get("name") for r in yaml.safe_load(vt)["dns"][
                             "dynamic_zone_var"]["CNAME"]].index("ca")), "old_name": "ca", "name": "ca",
                           "value": "elsewhere"}, "provided by fabric", "fabric's own name")):
    st, loc, done = dns_change("/bind9/zone/dynamic_zone_var/update", form)
    check(f"edit refused at Apply ({label}): said why, the old record kept, vars.yaml unchanged",
          why in done and open(f"{W}/fabric/config/vars.yaml").read() == vt, done[-1500:])
st, hd, *_ = req("POST", "/bind9/zone/dynamic_zone_var/update", POSTH, {"csrf": csrf, "type": "CNAME", "index": "x"},
                 cookie=session)
check("edit without a record picked: refused at once, saying why, nothing held",
      "pick a record to change" in urllib.parse.unquote_plus(hd.get("Location", "")), hd)
st, loc, done = dns_change("/bind9/zone/dynamic_zone_var/delete", {"type": "CNAME", "index": idx, "name": "wrong-name"})
# covers: web:post.bind9.zone.*.delete agent:post.zones.*.records.delete -
check("stale delete (name mismatch) refused at Apply, said", "record changed" in done, done[-1500:])
st, loc, done = dns_change("/bind9/zone/dynamic_zone_var/delete", {"type": "CNAME", "index": idx, "name": "shelfmark"})
# covers: web:post.bind9.zone.*.delete agent:post.zones.*.records.delete +
check("delete CNAME -> held, then removed from vars.yaml at Apply", "Waiting for Apply: Delete CNAME record shelfmark"
      in loc and "shelfmark" not in open(f"{W}/fabric/config/vars.yaml").read(), (loc, done[-1500:]))
# 2.1.2.22: the record form asks type, name, value (and priority, weight, port for MX and SRV only)
st, loc, done = dns_change("/bind9/zone/dynamic_zone_var/add", {"type": "CNAME", "name": "valued",
                                                                "value": "nas25-apps"})
check("add a CNAME from the form's one value -> saved with its target at Apply",
      "name: valued" in open(f"{W}/fabric/config/vars.yaml").read(), done[-1500:])
st, loc, done = dns_change("/bind9/zone/dynamic_zone_var/add", {"type": "MX", "name": "@", "value": "mail"})
check("an MX record without its priority is refused at Apply, saying why", "priority must be a number" in done,
      done[-1500:])
# fabric's own names: marked, and a delete refused naming the setting (the apply would add them back); the landing
# page's info is the admin's since 0.7.1 (2.1.4.6): not marked, deleted, and added again pointing elsewhere
st, hd, sc, body = req("GET", "/dns/zones?zone=dynamic_zone_var", ALICE, cookie=session)
rows = body.split("<tr>")
mark = {n: any(f">{n} " in r and "provided by fabric" in r for r in rows)
        for n in ("pi-core", "ca", "info", "calibre")}
check("fabric's own names (the host's A, ca) marked 'provided by fabric'; info and the admin's not",
      mark == {"pi-core": True, "ca": True, "info": False, "calibre": False}, mark)
# covers: web:post.bind9.zone.*.delete agent:post.zones.*.records.delete +
cn = [r.get("name") for r in yaml.safe_load(open(f"{W}/fabric/config/vars.yaml"))["dns"]["dynamic_zone_var"]["CNAME"]]
st, loc, done = dns_change("/bind9/zone/dynamic_zone_var/delete", {"record": f"CNAME|{cn.index('info')}|info"})
newest = done.split('<h3 class="small">')[1:2] or [""]    # the queue lists every apply, newest first
check("deleting info.<domain> works at Apply: an ordinary record now, gone from vars.yaml (the page stays at /info/)",
      "provided by fabric" not in newest[0] and "name: info" not in open(f"{W}/fabric/config/vars.yaml").read(),
      newest[0][:1500])
# covers: web:post.bind9.zone.*.add +
st, loc, done = dns_change("/bind9/zone/dynamic_zone_var/add", {"type": "CNAME", "name": "info",
                                                                "value": "nas25-apps"})
_cnames = (yaml.safe_load(open(f"{W}/fabric/config/vars.yaml"))["dns"]["dynamic_zone_var"].get("CNAME") or [])
check("info added again pointing at another machine (repointed), saved as the admin's record",
      {"name": "info", "canonical": "nas25-apps"} in _cnames, (done[-1500:], _cnames))
# covers: web:post.bind9.zone.*.delete agent:post.zones.*.records.delete -
cn = [r.get("name") for r in yaml.safe_load(open(f"{W}/fabric/config/vars.yaml"))["dns"]["dynamic_zone_var"]["CNAME"]]
st, loc, done = dns_change("/bind9/zone/dynamic_zone_var/delete", {"record": f"CNAME|{cn.index('ca')}|ca"})
check("deleting ca.<domain> is still refused at Apply: fabric's (the CA, and the CRL point), named with its setting",
      "provided by fabric" in done and "cname_ca" in done
      and any(r.get("name") == "ca" for r in yaml.safe_load(open(f"{W}/fabric/config/vars.yaml"))["dns"][
          "dynamic_zone_var"]["CNAME"]), done[-1500:])
st, loc, done = dns_change("/bind9/zone/dynamic_zone_var/delete", {"record": "A|0|pi-core"})
check("deleting the host's own A record is refused at Apply, naming hostname",
      "provided by fabric" in done and "hostname" in done, done[-1500:])
# the landing page's links, in their own section (2.1.2.22 item 4); kept on the record as before (2.1.4.2)
st, hd, sc, body = req("GET", "/dns/zones?view=landing", ALICE, cookie=session)
check("Landing page section: none linked yet, the add form lists the zone's records",
      st == 200 and "links to none of your records" in body and 'value="CNAME|0|calibre"' in body, body[:400])
# covers: web:post.bind9.landing.add agent:post.zones.*.records.link +
st, loc, done = dns_change("/bind9/landing/add", {"record": "CNAME|0|calibre", "link_label": "Calibre",
                                                   "link_port": "8083"})
vars_text = open(f"{W}/fabric/config/vars.yaml").read()
check("link calibre from the landing page -> held, then saved on the record (link: label, port) at DNS' Apply, "
      "listed", "Waiting for Apply: Link calibre from the landing page" in loc and "label: Calibre" in vars_text
      and "port: 8083" in vars_text
      and "https://calibre.lan.test:8083/" in req("GET", "/dns/zones?view=landing", ALICE, cookie=session)[3],
      (loc, done[-1500:]))
for form, why in (({"record": "CNAME|0|calibre", "link_port": "99999"}, "link port must be between"),
                  ({"record": "CNAME|0|calibre", "link_path": "no-slash"}, "invalid link path"),
                  ({"record": "CNAME|0|other"}, "record changed"), ({"record": ""}, "pick a record")):
    # covers: web:post.bind9.landing.add -
    st, loc, done = dns_change("/bind9/landing/add", form)
    check(f"link refused ({why}), saying why", why in loc or why in done, (loc, done[-1500:]))
# covers: web:post.bind9.landing.remove -
st, loc, done = dns_change("/bind9/landing/remove", {"record": "CNAME|0|other"})
check("stop linking a record changed since it was shown -> refused at Apply, saying why, the link kept",
      "record changed" in done and "Calibre" in open(f"{W}/fabric/config/vars.yaml").read(), done[-1500:])
# covers: web:post.bind9.landing.remove +
st, loc, done = dns_change("/bind9/landing/remove", {"record": "CNAME|0|calibre"})
check("stop linking calibre -> its link gone from vars.yaml at Apply",
      "Calibre" not in open(f"{W}/fabric/config/vars.yaml").read(), done[-1500:])
# the password policy edited in the Domain section (2.1.2.22 item 2), checked as the command checks it
POLICY = {"minimum_length": "14", "history": "24", "minimum_age_days": "1", "maximum_age_days": "365",
          "lockout_threshold": "5", "lockout_minutes": "30", "lockout_window_minutes": "15", "complexity": "on"}
# the form reaches fabric-agent, whose check of the caller (a Directory Administrator, 1.6.12.17.6) is the DC's: this
# suite has none, so a good policy is refused saying so and nothing is saved (fail closed); saved by a Directory
# Administrator through the same route against a real DC in tests/samba/domain.py



# covers: web:post.directory.domain.password-policy +
vars_before = open(f"{W}/fabric/config/vars.yaml").read()
st, hd, _sc, pbody = req("POST", "/directory/domain/password-policy", POSTH, {"csrf": csrf, **POLICY}, cookie=session)
check("password policy from the console: held for Policies' Apply by the real agent (its read of the policy "
      "as the version), vars.yaml unchanged", st == 303
      and "Waiting for Apply: Change the password policy" in urllib.parse.unquote_plus(hd.get("Location", ""))
      and open(f"{W}/fabric/config/vars.yaml").read() == vars_before, (st, hd.get("Location"), pbody[-600:]))
body = req("GET", "/directory/policies", ALICE, cookie=session)[3]
check("the top bar: 1 change pending on Policies, Review, Apply, Discard", "<strong>1 change pending</strong>" in body
      and 'action="/changes/policies/apply"' in body, body[:2000])
body = applied("policies", session)
# covers: web:post.changes.*.apply -
check("Apply: one job; the policy refused by fabric-agent without a DC to check the caller (fail closed), said in the "
      "queue; the change still pending; vars.yaml unchanged", "the domain controller is not running" in body
      and "Change the password policy" in body and "Apply 1 change" in body
      and open(f"{W}/fabric/config/vars.yaml").read() == vars_before, (APPLY_SAID, body[-2500:]))
st, hd, *_ = req("POST", "/changes/policies/discard", POSTH, {"csrf": csrf}, cookie=session)
# covers: web:post.changes.*.discard +
check("Discard: dropped, back on Policies", "Discarded 1 pending change" in urllib.parse.unquote_plus(
    hd.get("Location", "")), hd)
for form, why in (({"lockout_minutes": "5", "lockout_window_minutes": "15"}, "at least as long"),
                  ({"minimum_age_days": "400"}, "must be below"), ({"minimum_length": "x"}, "whole number")):
    # covers: web:post.directory.domain.password-policy -
    req("POST", "/directory/domain/password-policy", POSTH, {"csrf": csrf, **POLICY, **form}, cookie=session)
    body = applied("policies", session)
    check(f"password policy refused at Apply ({why}): said why (before the caller's check), vars.yaml unchanged",
          why in body and open(f"{W}/fabric/config/vars.yaml").read() == vars_before, body[-2000:])
    req("POST", "/changes/policies/discard", POSTH, {"csrf": csrf}, cookie=session)
# the sign-in suffixes (1.6.3.21): on Policies with the password policy, held for the same Apply
body = req("GET", "/directory/policies", ALICE, cookie=session)[3]
check("Policies shows the sign-in suffix with its form, and the three forms a person may type",
      'action="/directory/domain/signin-suffix"' in body and "<h2>Sign-in suffix" in body
      and "A person signs in as" in body, body[-3000:])
# covers: web:post.directory.domain.signin-suffix +
st, hd, _sc, pbody = req("POST", "/directory/domain/signin-suffix", POSTH,
                         {"csrf": csrf, "action": "set", "suffix": "People.Example.org"}, cookie=session)
check("sign-in suffix from the console: held for Policies' Apply by the real agent, vars.yaml unchanged", st == 303
      and "Waiting for Apply: Set the sign-in suffix to people.example.org"
      in urllib.parse.unquote_plus(hd.get("Location", ""))
      and open(f"{W}/fabric/config/vars.yaml").read() == vars_before, (st, hd.get("Location"), pbody[-600:]))
body = applied("policies", session)
check("Apply: refused by fabric-agent without a DC to check the caller (fail closed), said in the queue; the change "
      "still pending; vars.yaml unchanged", "the domain controller is not running" in body
      and "Set the sign-in suffix to people.example.org" in body
      and open(f"{W}/fabric/config/vars.yaml").read() == vars_before, body[-2500:])
req("POST", "/changes/policies/discard", POSTH, {"csrf": csrf}, cookie=session)
# covers: web:post.directory.domain.signin-suffix -
req("POST", "/directory/domain/signin-suffix", POSTH, {"csrf": csrf, "action": "rename", "suffix": "x.example.org"},
    cookie=session)
body = applied("policies", session)
check("sign-in suffix refused at Apply (an action that is none of the four): said why, vars.yaml unchanged",
      "is not one of" in body and open(f"{W}/fabric/config/vars.yaml").read() == vars_before, body[-2000:])
req("POST", "/changes/policies/discard", POSTH, {"csrf": csrf}, cookie=session)
st, hd, sc, body = req("GET", "/audit", ALICE, cookie=session)
# covers: web:get.audit agent:get.audit agent:post.events +
check("audit log records web actions with user", "User: alice (web) | Action: DNS_ADD" in body
      and "LOGIN_DENIED" in body, body[:400])

# ---- Step-CA tab: manual PKI through the agent
st, hd, sc, body = req("GET", "/pki", ALICE, cookie=session)
# covers: web:get.pki agent:get.pki.ca +
check("Step-CA tab shows the CA certificates", st == 200 and "Test Root CA" in body and "Test Intermediate CA" in body
      and "http://ca.lan.test/certs/" in body, body[:400])
views_ok = all(req("GET", f"/pki?view={v}", ALICE, cookie=session)[0] == 200
               for v in ("sign", "issue", "inspect", "convert", "issued"))
check("every Step-CA menu page renders", views_ok)
sso_pem, sso_key = open(f"{W}/sso.crt").read(), open(f"{W}/sso.key").read()
sso_der = subprocess.run(["openssl", "x509", "-in", f"{W}/sso.crt", "-outform", "DER"], capture_output=True).stdout
st, hd, body = req_upload("/stepca/inspect", POSTH, {"csrf": csrf}, {"file": ("sso.cer", sso_der)}, session)
# covers: web:post.stepca.inspect agent:post.pki.inspect +
check("inspect a DER upload -> decoded, marked as issued by this fabric",
      st == 200 and "sso.test" in body and "issued by this fabric" in body, (st, body[:300]))
st, hd, body = req_upload("/stepca/inspect", POSTH, {"csrf": csrf, "data": sso_key}, {}, session)
# covers: web:post.stepca.inspect agent:post.pki.inspect -
check("inspect refuses a pasted private key (400, not echoed)",
      st == 400 and "private key" in body and "BEGIN" not in body.split("<textarea")[0], st)
st, hd, body = req_upload("/stepca/inspect", POSTH, {"csrf": "nope"}, {"file": ("x.crt", sso_pem.encode())}, session)
check("upload with bad CSRF -> 403", st == 403, st)
subprocess.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{W}/dev.key", "-out",
                f"{W}/dev.csr", "-subj", "/CN=dev.lan.test", "-addext", "subjectAltName=DNS:dev.lan.test,IP:192.168.7.9"],
               check=True, capture_output=True)
st, hd, body = req_upload("/stepca/sign/review", POSTH, {"csrf": csrf}, {"csr_file": ("dev.csr", open(f"{W}/dev.csr", "rb").read())}, session)
# covers: web:post.stepca.sign.review agent:post.pki.describe-csr +
check("CSR upload -> review with names and a Sign button",
      st == 200 and "dev.lan.test, 192.168.7.9" in body and "Sign certificate" in body, body[:400])
st, hd, body = req_upload("/stepca/convert", POSTH, {"csrf": csrf, "key": sso_key}, {"cert_file": ("sso.crt", sso_pem.encode())}, session)
# covers: web:post.stepca.convert agent:post.pki.convert +
check("convert cert + key -> downloads incl. .p12 and a one-time password",
      st == 200 and 'download="sso.test.p12"' in body and 'download="sso.test.cer"' in body and "shown once" in body,
      body[:400])
st, hd, sc, body = req("POST", "/stepca/issue", POSTH, {"csrf": csrf, "cn": "bad name!", "key_type": "RSA-2048",
                                                        "days": "30"}, cookie=session)
# covers: web:post.stepca.issue agent:post.pki.issue -
check("invalid request -> form again with the reason (400)", st == 400 and "not a host name" in body, (st, body[:300]))
# a revocation is done at once by the real agent (2.1.8.23); issuing and revoking for real need step-ca (tests/pki
# covers them through the agent, tests/webui/test_devserver.py the pages), so here the refusals alone
# covers: web:get.pki.issued.* -
check("a certificate that is not there answers 404", req("GET", "/pki/issued/00", ALICE, cookie=session)[0] == 404)
# covers: web:post.stepca.revoke agent:post.pki.revoke -
st, hd, *_ = req("POST", "/stepca/revoke", POSTH, {"csrf": csrf, "target": "ghost.lan.test", "reason": "superseded"},
                 cookie=session)
where = urllib.parse.unquote_plus(hd.get("Location", ""))
check("Revoke a certificate the ledger does not have: refused at once by the real agent, said, nothing pending",
      st == 303 and where.startswith("/pki?view=issued") and "no certificate named 'ghost.lan.test'" in where
      and "change pending" not in where, (st, where))
# Issued and Lifetimes through the real agent (2.1.5.13, 2.1.5.14); revoking and applying for real need Step-CA, which
# tests/pki/console.py runs: here the lists, the confirmation and the refusals
st, hd, sc, body = req("GET", "/pki?view=issued", ALICE, cookie=session)
check("PKI · Issued through the real agent: the list, its filter, Revoke a certificate not listed; fabric's own said "
      "to be unfound (these settings have no hostnames), Step-CA's database not there yet (nothing to list, no "
      "warning), nothing failing",
      st == 200 and 'action="/stepca/revoke/review"' in body and "source=acme" in body
      and "fabric's own certificates are not listed: the setting hostname_" in html.unescape(body)
      and "Step-CA's own certificates (ACME" not in html.unescape(body),
      (st, body.split("<main", 1)[-1][:1500]))
# covers: web:post.stepca.revoke.review agent:post.pki.lookup +
st, hd, body = req_upload("/stepca/revoke/review", POSTH, {"csrf": csrf}, {"cert_file": ("sso.crt", sso_pem.encode())},
                          session)
check("Revoke a certificate not listed, by its file: this CA signed it, so its confirmation (its name typed again, the "
      "file sent again with it)", st == 200 and "Type <code>sso.test</code>" in body and 'name="pem"' in body
      and 'action="/stepca/revoke"' in body, (st, body[-1500:]))
inter_pem = open(f"{W}/stepca/data/certs/intermediate_ca.crt").read()
# covers: web:post.stepca.revoke.review agent:post.pki.lookup -
for what, form, why in (("a serial that is not hexadecimal", {"serial": "zz-top"}, "is not a serial"),
                        ("a pasted text that is not a certificate", {"cert": "hello"}, "not a certificate"),
                        ("the CA's own intermediate", {"cert": inter_pem}, "own CA certificate"),
                        ("a serial this CA never signed", {"serial": "0BADBAD0"}, "signed no certificate")):
    st, hd, body = req_upload("/stepca/revoke/review", POSTH, {"csrf": csrf, **form}, {}, session)
    check(f"negative: Revoke a certificate not listed: {what}: refused on Issued (400), saying why",
          st == 400 and why in html.unescape(body), (st, body[:600]))
# covers: web:get.pki.lifetimes agent:get.pki.lifetimes +
st, hd, sc, body = req("GET", "/pki/lifetimes", ALICE, cookie=session)
check("PKI · Lifetimes through the real agent: the values as set, its form, the hostnames missing said", st == 200
      and 'action="/stepca/lifetimes"' in body and 'value="47"' in body and "the setting hostname_" in body,
      (st, body[-1500:]))
vars_before = open(f"{W}/fabric/config/vars.yaml").read()
st, hd, *_ = req("POST", "/stepca/lifetimes", POSTH, {"csrf": csrf, "service_days": "47", "renew_after_days": "47"},
                 cookie=session)
where = urllib.parse.unquote_plus(hd.get("Location", ""))
# covers: web:post.stepca.lifetimes -
check("negative: renew at the lifetime's end: refused by the real agent when held, said, nothing pending or changed",
      st == 303 and "at least 1 day before the end" in where and "Waiting for Apply" not in where
      and open(f"{W}/fabric/config/vars.yaml").read() == vars_before, (st, where))
st, hd, *_ = req("POST", "/stepca/lifetimes", POSTH, {"csrf": csrf, "service_days": "40"}, cookie=session)
where = urllib.parse.unquote_plus(hd.get("Location", ""))
check("negative: a lifetime longer than this suite's 2-day intermediate has left: refused when held, said, nothing "
      "pending or changed", st == 303 and "longer than the intermediate CA has left" in where
      and "Waiting for Apply" not in where and open(f"{W}/fabric/config/vars.yaml").read() == vars_before, (st, where))
st, hd, *_ = req("POST", "/stepca/lifetimes", POSTH, {"csrf": csrf, "renew_after_days": "20"}, cookie=session)
where = urllib.parse.unquote_plus(hd.get("Location", ""))
# covers: web:post.stepca.lifetimes +
check("a Lifetimes change is held for PKI's Apply, the settings unchanged until then (the intermediate's limit "
      "applies only to what is changed)", st == 303
      and "Waiting for Apply: Set certificate lifetimes: renew after days 20" in where
      and open(f"{W}/fabric/config/vars.yaml").read() == vars_before, (st, where))
st, _, _, body = req("GET", "/pki/lifetimes", ALICE, cookie=session)
check("...the page shows the top bar's Apply", 'action="/changes/pki/apply"' in body, body[:1500])
req("POST", "/changes/pki/discard", POSTH, {"csrf": csrf}, cookie=session)

# ---- the Directory tab without the domain controller: the page says so, nothing breaks
st, hd, sc, body = req("GET", "/directory/people", ALICE, cookie=session)
check("Directory tab reports an unreachable directory instead of failing", st == 200 and "could not be read" in body, (st, body[:300]))
st, hd, sc, body = req("GET", "/directory/people/jim", ALICE, cookie=session)
check("a person's page without a DC: fabric-agent's refusal said on it, no action offered (fail closed)",
      st == 200 and "could not be read" in body and "/directory/people/jim/" not in body, (st, body[-1500:]))
st, hd, sc, body = req("GET", "/directory/groups", ALICE, cookie=session)
check("Groups without a DC: the page, the refusal said on it", st == 200 and "could not be read" in body,
      (st, body[-1500:]))
st, hd, sc, body = req("GET", "/directory/groups/lab", ALICE, cookie=session)
check("a group's page without a DC: the refusal said, no form", st == 200 and "could not be read" in body
      and "/directory/groups/lab/" not in body, (st, body[-1500:]))
st, hd, *_ = req("POST", "/directory/groups/lab/members", POSTH, {"csrf": csrf, "action": "add", "member": "sam"},
                 cookie=session)
check("a member change without a DC to read the group: refused when held (fail closed), back on its page",
      hd.get("Location", "").startswith("/directory/groups/lab") and "no domain controller set up"
      in urllib.parse.unquote_plus(hd.get("Location", "")), hd.get("Location"))
st, hd, sc, body = req("GET", "/directory", ALICE, cookie=session)
check("the Directory's Overview without a DC: the page, the directory's refusal said on it",
      st == 200 and "Directory · Overview" in body and "could not be read" in body, (st, body[-1500:]))
st, hd, *_ = req("POST", "/directory/people/jim/edit", POSTH, {"csrf": csrf, "title": "Boss"}, cookie=session)
check("an Edit without a DC to read the person first: refused, said, back on the person's page, nothing held",
      hd.get("Location", "").startswith("/directory/people/jim") and "no domain controller set up"
      in urllib.parse.unquote_plus(hd.get("Location", "")) and "change pending" not in
      req("GET", "/directory/people/jim", ALICE, cookie=session)[3], hd.get("Location"))
st, hd, sc, body = req("GET", "/pki?view=issue", ALICE, cookie=session)
check("Step-CA still works without the directory (no device list)", st == 200 and 'select name="device"' not in body, st)

st, hd, sc, body = req("GET", "/secrets", ALICE, cookie=session)
check("OpenBao tab reports an unreachable vault instead of failing", st == 200 and "Unreachable" in body, (st, body[:300]))
st, hd, sc, body = req("GET", "/secrets/unlock", ALICE, cookie=session)
# covers: web:get.secrets.* +
check("unlock methods page renders from the host, every method type addable",
      st == 200 and "Add an unlock method" in body and "arrives next" not in body, (st, body[:300]))
st, hd, *_ = req("POST", "/openbao/rotate", POSTH, {"csrf": csrf, "confirm": "x"}, cookie=session)
# covers: web:post.openbao.rotate -
check("vault change: the host name must be typed", st == 303 and "Type+this+host" in hd.get("Location", ""), hd)
st, hd, *_ = req("POST", "/openbao/rotate", POSTH, {"csrf": csrf, "confirm": "pi-core"}, cookie=session)
# covers: agent:post.vault.rotate -
check("vault change: confirmed and fresh -> reaches the agent (which refuses: this test host has no vault key)",
      st == 303 and "no+vault+key" in hd.get("Location", ""), hd)
st, hd, *_ = req("POST", "/openbao/slots/add-hsm", POSTH, {"csrf": csrf, "confirm": "pi-core"}, cookie=session)
# covers: web:post.openbao.slots.add-hsm agent:post.vault.slots.add-hsm -
check("add HSM: the agent refuses an empty endpoint (validated before anything is touched)",
      "endpoint" in hd.get("Location", "") and "err=" in hd.get("Location", ""), hd)
st, hd, *_ = req("POST", "/openbao/slots/add-usb", POSTH, {"csrf": csrf, "confirm": "pi-core", "disk": "/dev/nope"},
                 cookie=session)
# covers: web:post.openbao.slots.add-usb agent:post.vault.slots.add-usb -
check("add USB: the agent refuses a disk that does not exist", "not+a+disk" in hd.get("Location", ""), hd)
st, hd, *_ = req("POST", "/openbao/slots/add-security-key", POSTH,
                 {"csrf": csrf, "confirm": "pi-core", "token": "/tmp/evil.so|1234", "pin": "123456", "key": "new"},
                 cookie=session)
# covers: web:post.openbao.slots.add-security-key agent:post.vault.slots.add-security-key -
check("add security key: a library not on the allowed list is never loaded", "allowed+list" in hd.get("Location", ""), hd)
(st, hd, sc, body), _, _ = login(tamper="stale")
stale = cookie_val(sc, "__Host-webui")
st, hd, sc, body = req("GET", "/secrets/unlock", ALICE, cookie=stale)
stale_csrf = body.split('name="csrf" value="')[1].split('"')[0]
st, hd, *_ = req("POST", "/openbao/rotate", POSTH, {"csrf": stale_csrf, "confirm": "pi-core"}, cookie=stale)
check("vault change with a sign-in older than 5 minutes -> sign in again first (step-up)",
      st == 303 and hd.get("Location", "").startswith("/login?next=/secrets/unlock%3Fsigned_in%3D1"), hd)
(st, hd, sc, body), _, _ = login(next_path="/secrets/unlock?signed_in=1")
check("after signing in, back to where the change was made", st == 200 and "url=/secrets/unlock?signed_in=1" in body, body[:300])
(st, hd, sc, body), _, _ = login(next_path="//evil.test/x")
check("next= cannot leave this site (no open redirect)", st == 200 and 'url=/"' in body and "evil" not in body, body[:300])

# ---- BIND9 tab: TSIG keys for a zone
st, hd, sc, body = req("GET", "/dns/zones?view=tsig", ALICE, cookie=session)
check("TSIG view offers New TSIG key by mode (2.1.4.12): ACME (DNS-01) or Custom", st == 200 and "New TSIG key" in body
      and "view=newkey&amp;mode=acme" in body and "view=newkey&amp;mode=custom" in body, st)
st, hd, sc, body = req("GET", "/dns/zones?view=newkey&mode=custom", ALICE, cookie=session)
check("Custom mode: today's menu (scopes, hosts, record types)", st == 200 and 'name="scope"' in body
      and "acme-hosts" in body and 'name="hosts"' in body and 'name="type_A"' in body, st)
st, hd, sc, body = req("POST", "/bind9/tsig/create", POSTH, {"csrf": csrf, "name": "npm-certbot", "zone": "lan.test",
                                                              "scope": "acme-hosts", "hosts": "npm, nas"}, cookie=session)
secret = body.split('<code class="secret">')[1].split("<")[0] if '<code class="secret">' in body else ""
# covers: web:post.bind9.tsig.create agent:post.tsig +
check("create TSIG key -> secret and rfc2136.ini shown once; done at once, BIND given it by DNS' deploy (refused "
      "here: this suite runs no BIND, said)", st == 200 and secret and "dns_rfc2136_name = npm-certbot" in body
      and "BIND did not take it yet" in html.unescape(body), body[:600])
vt = open(f"{W}/fabric/config/vars.yaml").read()
check("...key saved, secret kept out of vars.yaml", "npm-certbot" in vt and secret not in vt
      and secret in open(f"{W}/fabric/config/fabric-secrets.yml").read())
st, hd, sc, body = req("GET", "/dns/zones?view=tsig", ALICE, cookie=session)
# covers: agent:get.tsig +
check("TSIG list shows the key's rights, never its secret",
      "_acme-challenge.npm.lan.test" in body and secret not in body, body[:300])
st, hd, sc, body = req("POST", "/bind9/tsig/create", POSTH, {"csrf": csrf, "name": "x", "zone": "evil.test",
                                                              "scope": "acme-zone"}, cookie=session)
# covers: web:post.bind9.tsig.create agent:post.tsig -
check("TSIG key for a zone fabric does not serve -> refused", st == 400 and "forward zones" in body, st)
st, hd, sc, body = req("POST", "/bind9/tsig/npm-certbot/rotate", POSTH, {"csrf": csrf}, cookie=session)
new = body.split('<code class="secret">')[1].split("<")[0] if '<code class="secret">' in body else ""
# covers: web:post.bind9.tsig.*.rotate agent:post.tsig.*.rotate +
check("rotate -> a new secret", st == 200 and new and new != secret, st)
st, loc, done = dns_change("/bind9/tsig/npm-certbot/delete", {})
# covers: web:post.bind9.tsig.*.delete agent:post.tsig.*.delete +
check("remove TSIG key -> held, removed at DNS' Apply", "Waiting for Apply: Remove TSIG key npm-certbot" in loc
      and "npm-certbot" not in open(f"{W}/fabric/config/vars.yaml").read(), (loc, done[-1500:]))
vt = open(f"{W}/fabric/config/vars.yaml").read()
st, hd, sc, body = req("POST", "/bind9/tsig/ghost/rotate", POSTH, {"csrf": csrf}, cookie=session)
# covers: web:post.bind9.tsig.*.rotate -
check("rotate a TSIG key that does not exist -> refused (400, named), nothing changed",
      st == 400 and "no TSIG key named" in body and "ghost" in body
      and open(f"{W}/fabric/config/vars.yaml").read() == vt, (st, body[:300]))
st, loc, done = dns_change("/bind9/tsig/ghost/delete", {})
# covers: web:post.bind9.tsig.*.delete -
check("remove a TSIG key that does not exist -> refused at Apply (named), nothing changed",
      "no TSIG key named 'ghost'" in done and open(f"{W}/fabric/config/vars.yaml").read() == vt, done[-1500:])
st, hd, sc, body = req("POST", "/bind9/tsig/acme-old/delete", POSTH, {"csrf": "nope"}, cookie=session)
check("TSIG delete with a bad CSRF token -> 403, nothing changed",
      st == 403 and open(f"{W}/fabric/config/vars.yaml").read() == vt, st)

# ---- 2.1.4.12 to 2.1.4.14: ACME (DNS-01) mode picks the zone's records; Edit names keeps the secret, held for Apply
for form in ({"type": "A", "name": "proxy", "ip": "192.168.7.60"}, {"type": "CNAME", "name": "web", "target": "proxy"}):
    dns_change("/bind9/zone/dynamic_zone_var/add", form)
st, hd, sc, body = req("GET", "/dns/zones?view=newkey&mode=acme", ALICE, cookie=session)
check("ACME mode: first the zone", st == 200 and 'name="zone"' in body and "lan.test" in body
      and 'name="rec_' not in body, st)
st, hd, sc, body = req("GET", "/dns/zones?view=newkey&mode=acme&zone=lan.test", ALICE, cookie=session)
check("ACME mode: then the zone's records, an A record also with its aliases (web)", st == 200
      and 'name="rec_proxy"' in body and 'name="ali_proxy"' in body and 'name="rec_web"' in body
      and 'name="ali_web"' not in body and "web" in body.split('name="ali_proxy"')[-1][:200], body[:300])
st, hd, sc, body = req("GET", "/dns/zones?view=newkey&mode=acme&zone=evil.test", ALICE, cookie=session)
check("ACME mode: a zone fabric does not serve -> 400, saying so", st == 400 and "not one of this fabric" in body, st)
vt = open(f"{W}/fabric/config/vars.yaml").read()
st, hd, sc, body = req("POST", "/bind9/tsig/create", POSTH, {"csrf": csrf, "name": "acme-web", "zone": "lan.test",
                                                              "scope": "acme", "rec_printer": "1"}, cookie=session)
# covers: web:post.bind9.tsig.create agent:post.tsig -
check("ACME mode: a name that is not a record of the zone -> refused (400, says why), nothing saved",
      st == 400 and "printer is not a record of lan.test" in html.unescape(body)
      and open(f"{W}/fabric/config/vars.yaml").read() == vt, (st, body[:300]))
st, hd, sc, body = req("POST", "/bind9/tsig/create", POSTH, {"csrf": csrf, "name": "acme-web", "zone": "lan.test",
                                                              "scope": "acme", "rec_pi-core": "1", "ali_proxy": "1"},
                       cookie=session)
saved = yaml.safe_load(open(f"{W}/fabric/config/vars.yaml"))
key = next((k for k in saved.get("tsig_keys") or [] if k["name"] == "acme-web"), {})
secret = body.split('<code class="secret">')[1].split("<")[0] if '<code class="secret">' in body else ""
# covers: web:post.bind9.tsig.create agent:post.tsig +
check("ACME mode: the key made with exactly the picks (a record, a record with its aliases), TXT only",
      st == 200 and secret and key.get("records") == ["pi-core"] and key.get("records_with_aliases") == ["proxy"]
      and key.get("record_types") == ["TXT"] and not key.get("any_name") and not key.get("primary"), (st, key))
st, hd, sc, body = req("GET", "/dns/zones?view=key&key=acme-web", ALICE, cookie=session)
check("the key's page: ACME (DNS-01), Edit names with each name's Remove, the record with its aliases and what it "
      "covers today", st == 200 and "ACME (DNS-01)" in body and "Edit names" in body
      and 'name="drop" value="pi-core"' in body and 'name="drop_with_aliases" value="proxy"' in body
      and "proxy, web" in body and 'value="rec:web"' in body and 'name="typed"' not in body, body[:300])
st, hd, sc, body = req("GET", "/dns/zones?zone=dynamic_zone_var", ALICE, cookie=session)
check("the record form says a new alias of proxy widens acme-web (2.1.4.14)",
      "gives the" in body and "acme-web" in body and "<code>proxy</code>" in body, body[:300])
st, hd, *_ = req("POST", "/bind9/tsig/acme-web/update", POSTH, {"csrf": csrf, "pick": "rec:web"}, cookie=session)
loc = urllib.parse.unquote_plus(hd.get("Location", ""))
held_vars = yaml.safe_load(open(f"{W}/fabric/config/vars.yaml"))
check("Edit names: add web -> held on DNS -> Zones, said as the change, vars.yaml unchanged until Apply",
      st == 303 and "Waiting for Apply: Change TSIG key acme-web: add web" in loc
      and next(k for k in held_vars["tsig_keys"] if k["name"] == "acme-web").get("records") == ["pi-core"], loc)
done = applied("zones", session)
saved = yaml.safe_load(open(f"{W}/fabric/config/vars.yaml"))
key = next((k for k in saved.get("tsig_keys") or [] if k["name"] == "acme-web"), {})
# covers: web:post.bind9.tsig.*.update agent:post.tsig.*.update +
check("...DNS' Apply: web added through the agent's route, the secret kept (no new secret made)",
      key.get("records") == ["pi-core", "web"] and secret in open(f"{W}/fabric/config/fabric-secrets.yml").read()
      and "TSIG_UPDATE" in open(f"{W}/fabric/archive/audit.log").read(), (key, done[-600:]))
st, loc, done = dns_change("/bind9/zone/dynamic_zone_var/add", {"type": "CNAME", "name": "wiki", "target": "web"})
check("a CNAME to an alias of proxy: the hold names the key it widens (the Review's row, 2.1.4.14)",
      "Add CNAME record wiki" in loc and "TSIG key acme-web may update this name's _acme-challenge" in loc, loc)
st, loc, done = dns_change("/bind9/tsig/acme-web/update", {"drop_with_aliases": "proxy"})
saved = yaml.safe_load(open(f"{W}/fabric/config/vars.yaml"))
key = next((k for k in saved.get("tsig_keys") or [] if k["name"] == "acme-web"), {})
check("Edit names: a record with its aliases removed whole", "Change TSIG key acme-web: remove proxy and its aliases"
      in loc and "records_with_aliases" not in key, (loc, key))
vt = open(f"{W}/fabric/config/vars.yaml").read()
for form, why in (({"pick": "rec:printer"}, "printer is not a record of lan.test"),
                  ({"drop": "nas"}, "nas is not granted to TSIG key acme-web"),
                  ({"pick": "rec:web"}, "web is already granted"),
                  ({"pick": "ali:web"}, "web is not an A or AAAA record"),
                  ({"typed": "anything"}, "not a record of lan.test"),
                  ({}, "nothing to change")):
    st, loc, done = dns_change("/bind9/tsig/acme-web/update", form)
    # covers: web:post.bind9.tsig.*.update -
    check(f"Edit names refused when held ({why}): said on the key's page, nothing held or changed",
          why in loc and "Waiting for Apply" not in loc and "view=key" in loc
          and open(f"{W}/fabric/config/vars.yaml").read() == vt, loc)
dns_change("/bind9/tsig/acme-web/update", {"drop": "pi-core"})
st, loc, done = dns_change("/bind9/tsig/acme-web/update", {"drop": "web"})
check("Edit names: the key's last name -> refused, 'remove the key instead', nothing changed",
      "remove the key instead" in loc
      and next(k for k in yaml.safe_load(open(f"{W}/fabric/config/vars.yaml"))["tsig_keys"]
               if k["name"] == "acme-web").get("records") == ["web"], loc)
st, loc, done = dns_change("/bind9/tsig/ghost/update", {"pick": "rec:web"})
check("Edit names of a key no longer there -> refused, named", "no TSIG key named 'ghost'" in loc, loc)
st, hd, *_ = req("POST", "/bind9/tsig/acme-web/update", POSTH, {"csrf": "nope", "pick": "rec:proxy"}, cookie=session)
check("Edit names with a bad CSRF token -> 403", st == 403, st)
st, hd, sc, body = req("POST", "/stepca/acme/enroll", POSTH, {"csrf": csrf, "host": "nas", "domain": "lan.test"},
                       cookie=session)
# covers: web:post.stepca.acme.enroll +
check("ACME enroll a machine for DNS-01 -> its key acme-nas, the secret and rfc2136.ini shown once",
      st == 200 and '<code class="secret">' in body and "dns_rfc2136_name = acme-nas" in body
      and "acme-nas" in open(f"{W}/fabric/config/vars.yaml").read(), (st, body[:300]))
st, hd, sc, body = req("GET", "/pki/acme", ALICE, cookie=session)
check("Step-CA ACME view lists the enrolled machine and the directory",
      st == 200 and "nas.lan.test" in body and "https://ca.lan.test/acme/acme/directory" in body, (st, body[:300]))
# covers: web:get.pki.acme.* +-
st, hd, sc, body = req("GET", "/pki/acme/acme-nas", ALICE, cookie=session)
check("an enrolled machine's page: its key and Withdraw; one not enrolled answers 404", st == 200
      and 'action="/bind9/tsig/acme-nas/delete"' in body
      and req("GET", "/pki/acme/acme-ghost", ALICE, cookie=session)[0] == 404, (st, body[-1200:]))
vt = open(f"{W}/fabric/config/vars.yaml").read()
st, hd, sc, body = req("POST", "/stepca/acme/enroll", POSTH, {"csrf": csrf, "host": "nas2", "domain": "evil.test"},
                       cookie=session)
# covers: web:post.stepca.acme.enroll -
check("ACME enroll for a zone fabric does not serve -> the ACME view again with the reason (400), no key made",
      st == 400 and "forward zones" in body and open(f"{W}/fabric/config/vars.yaml").read() == vt, (st, body[:300]))
st, hd, sc, body = req("GET", "/audit", ALICE, cookie=session)
check("audit log records TSIG and PKI actions", "TSIG_ADD" in body and "TSIG_SECRET" in body
      and "PKI_CONVERT" in body, body[:300])

# the session's end on the page (manual 1.8.2): a minute's warning, then the page is left
st, hd, sc, body = req("GET", "/audit", ALICE, cookie=session)
check("a signed-in page leaves itself when the session would end (idle 900 s), and times its warning a minute before",
      '<noscript><meta http-equiv="refresh" content="902;url=/session/ended?next=/audit">' in body
      and 'href="/static/timer.css?warn=840&amp;shown=60"></noscript>' in body and 'action="/session/keep"' in body
      and '<script src="/static/session.js" defer></script>' in body and 'data-left="900"' in body
      and "script-src 'self'" in hd.get("Content-Security-Policy", "")
      and "unsafe" not in hd.get("Content-Security-Policy", ""), body[:600])
st, hd, sc, body = req("GET", "/static/session.js", ALICE)
check("the console's one script (2.1.8.71) is served as a script",
      st == 200 and hd.get("Content-Type", "").startswith("text/javascript") and "session-warn" in body, (st, hd))
st, hd, sc, body = req("POST", "/session/keep", POSTH, {"csrf": csrf, "next": "/audit", "quiet": "1"}, cookie=session)
check("Stay signed in, asked by the script -> 204, nothing to load", st == 204 and not hd.get("Location"), (st, hd))
st, hd, sc, body = req("POST", "/session/keep", POSTH, {"csrf": "wrong", "quiet": "1"}, cookie=session)
check("negative: ...refused without the page's token (403)", st == 403, st)
st, hd, sc, body = req("GET", "/static/timer.css?warn=840&shown=60", ALICE)
check("the warning's timing is a stylesheet (no inline style, no script)",
      st == 200 and hd.get("Content-Type", "").startswith("text/css") and "animation-delay:840s" in body, (st, body))
st, hd, sc, body = req("POST", "/session/keep", POSTH, {"csrf": csrf, "next": "/audit"}, cookie=session)
# covers: web:post.session.keep +
check("Stay signed in -> back to the page that was open", st == 303 and hd.get("Location") == "/audit", (st, hd))
st, hd, sc, body = req("POST", "/session/keep", POSTH, {"csrf": csrf, "next": "https://evil.test/"}, cookie=session)
check("negative: Stay signed in never goes to another site", st == 303 and hd.get("Location") == "/", (st, hd))
st, hd, sc, body = req("POST", "/session/keep", POSTH, {"csrf": "wrong", "next": "/audit"}, cookie=session)
# covers: web:post.session.keep -
check("negative: Stay signed in without the page's token is refused (403)",
      st == 403 and "CSRF check failed" in body, (st, body[:200]))
st, hd, sc, body = req("GET", "/session/ended?next=/audit", ALICE, cookie=session)
check("a window whose timer ran out while the session is in use elsewhere shows no data, and a way back",
      st == 200 and "This window was closed" in body and 'href="/audit"' in body and "TSIG_ADD" not in body
      and 'class="side"' not in body, (st, body[:300]))
st, hd, sc, body = req("GET", "/session/ended?next=/audit", ALICE)
check("negative: with no session it goes to the sign-in, coming back to the page",
      st == 303 and hd.get("Location") == "/login?next=%2Faudit", (st, hd))

st, hd, sc, body = req("POST", "/logout", POSTH, {"csrf": csrf}, cookie=session)
# covers: web:post.logout +
check("logout -> Keycloak end-session with id_token_hint",
      st == 303 and "/protocol/openid-connect/logout?id_token_hint=" in hd.get("Location", ""), hd)
st, *_ = req("GET", "/", ALICE, cookie=session)
check("session invalid after logout", st == 303, st)

print("--- role bundles in the pages (RBAC)")
(st, hd, sc, body), _, _ = login(roles=tuple(AUDITOR_ROLES))
aud = cookie_val(sc, "__Host-webui")
check("an auditor signs in", st == 200 and aud, st)
st, _, _, body = req("GET", "/dns/zones", ALICE, cookie=aud)
check("auditor: DNS records shown, no add/delete forms, no Apply", st == 200 and "nas25-apps" in body
      and "/bind9/zone/dynamic_zone_var/add" not in body and "/bind9/zones/new" not in body
      and 'action="/changes/zones/apply"' not in body, body[:300])
st, _, _, body = req("GET", "/pki", ALICE, cookie=aud)
check("auditor: Step-CA without Sign / New key / Convert", st == 200 and "Sign a CSR" not in body
      and "New key + certificate" not in body and "Certificate authority" in body, body[:300])
st, _, _, body = req("GET", "/secrets/unlock", ALICE, cookie=aud)
check("auditor: unlock methods listed, no rotate / add / remove", st == 200 and 'action="/openbao/rotate"' not in body
      and "/openbao/slots/add-usb" not in body, body[:300])
st, hd, _, body = req("GET", "/", ALICE, cookie=aud)
check("auditor: every tab shown (all read permissions)", all(f'href="{t}"' in body for t in ("/dns/zones", "/pki", "/directory", "/secrets")))
st, hd, _, body = req("POST", "/bind9/zone/dynamic_zone_var/add", POSTH,
                      {"csrf": cookie_csrf(aud), "type": "A", "name": "sneaky", "ip": "192.168.7.9"}, cookie=aud)
# covers: web:post.bind9.zone.*.add agent:post.zones.*.records -
check("auditor: a crafted POST is refused by fabric-agent when held (permission named), nothing held or saved",
      (st == 403 and "dns:write" in body or st == 303 and "dns:write" in urllib.parse.unquote_plus(
          hd.get("Location", ""))) and "sneaky" not in open(f"{W}/fabric/config/vars.yaml").read(),
      (st, hd.get("Location"), body[:200]))
st, _, _, body = req("POST", "/kea/on", POSTH, {"csrf": cookie_csrf(aud), "interface": "eth0",
                                                "subnet": "10.20.0.0/24", "pool": "10.20.0.100 - 10.20.0.199"}, cookie=aud)
# covers: web:post.kea.on agent:post.dhcp.on -
check("auditor: turning DHCP on is refused by fabric-agent (403, dhcp:write)",
      st == 403 and "dhcp:write" in body and "install_kea: true" not in open(f"{W}/fabric/config/vars.yaml").read(),
      (st, body[:200]))
netops = bundle_roles("fabric-network-operator")
(st, hd, sc, body), _, _ = login(roles=tuple(netops))
net = cookie_val(sc, "__Host-webui")
st, _, _, body = req("GET", "/", ALICE, cookie=net)
check("network operator: no Directory or 802.1X tab (no device management)",
      "Directory</a>" not in body and "802.1X</a>" not in body and 'href="/dns/zones"' in body, body[:300])
(st, hd, sc, body), _, _ = login(roles=tuple(bundle_roles("fabric-pki-operator")))
pkiop = cookie_val(sc, "__Host-webui")
st, _, _, body = req("GET", "/dns/zones", ALICE, cookie=pkiop)
# covers: web:get.dns.zones -
check("PKI operator (no dns:read): the BIND9 page is refused by fabric-agent (403, the permission named)",
      st == 403 and "dns:read" in body and "nas25-apps" not in body, (st, body[:300]))
vt = open(f"{W}/fabric/config/vars.yaml").read()
st, hd, _sc, body = req("POST", "/directory/devices/printer/certs/unlink", POSTH,
                     {"csrf": cookie_csrf(aud), "sha256": "aa" * 32}, cookie=aud)
# covers: web:post.directory.devices.*.certs.unlink -
check("auditor: unlinking a device's certificate is refused by fabric-agent when held (pki:link-device named), "
      "nothing changed", st == 303 and "pki:link-device" in urllib.parse.unquote_plus(hd.get("Location", ""))
      and open(f"{W}/fabric/config/vars.yaml").read() == vt, (st, hd))
# host groups and sudo rules (manual 1.6.11.7): refused before the directory is asked; the changes themselves against a
# real DC in tests/samba/hostgroups.py
for path, form, perm in (("/directory/hostgroups/_new", {"name": "web"}, "machines:admin"),
                         ("/directory/hostgroups/_form/members", {"group": "web", "machine": "ws1", "action": "add"},
                          "machines:admin"),
                         ("/directory/hostgroups/web/delete", {}, "machines:admin"),
                         ("/directory/sudo/_new", {"name": "r", "users": "alice", "commands": "/bin/true"},
                          "sudo:admin"),
                         ("/directory/sudo/r/delete", {}, "sudo:admin"),
                         ("/directory/machines/ws1/type", {"type": "server", "move": "yes"}, "machines:admin"),
                         ("/directory/machines/ws1/move", {"path": "machines"}, "machines:admin"),
                         ("/directory/machines/ws1/groups", {"action": "add", "group": "hosts-web"},
                          "machines:admin")):
    st, _, _sc, body = req("POST", path, POSTH, {"csrf": cookie_csrf(aud), **form}, cookie=aud)
    # covers: web:post.directory.machines.*.type -
    # covers: web:post.directory.machines.*.move web:post.directory.machines.*.groups -
    # covers: web:post.directory.hostgroups._new web:post.directory.hostgroups._form.members -
    # covers: web:post.directory.hostgroups.*.delete web:post.directory.sudo._new web:post.directory.sudo.*.delete -
    check(f"auditor: {path} is refused by fabric-agent when held (the change's own permission, {perm}, named)",
          st == 303 and perm in urllib.parse.unquote_plus(_.get("Location", "")), (st, _))

st, _, _sc, body = req("POST", "/directory/machines/ws1/keytab", POSTH,
                       {"csrf": cookie_csrf(aud), "service": "HTTP", "user": "www-data"}, cookie=aud)
# covers: web:post.directory.machines.*.keytab -
check("auditor: a service's keytab command is refused by fabric-agent at once (403, machines:admin named; it is not "
      "held, it changes nothing)", st == 403 and "machines:admin" in body, (st, body[:300]))
st, _, _sc, body = req("GET", "/directory/computers", ALICE, cookie=aud)
check("auditor: Computers through the real agent (domain:read), no DC here: why said on the page, no Add computer",
      st == 200 and "The computers could not be read" in body and "/directory/computers/_new" not in body,
      (st, body[-800:]))
st, _, _sc, body = req("GET", "/directory/computers/ws1", ALICE, cookie=aud)
check("auditor: a computer's page without a DC: why said, no form", st == 200
      and "This computer could not be read" in body and "/directory/machines/ws1/" not in body, (st, body[-800:]))
st, _, _sc, body = req("GET", "/directory/ous", ALICE, cookie=aud)
check("auditor: OUs through the real agent (domain:read), no DC here: why said on the page, no Create OU",
      st == 200 and "The OUs could not be read" in body and "/directory/ous/_new" not in body, (st, body[-800:]))
st, _, _sc, body = req("POST", "/directory/ous/_form/delete", POSTH, {"csrf": cookie_csrf(aud), "ou": "people/x"},
                       cookie=aud)
check("auditor: an OU's Delete is refused by fabric-agent when held (ous:admin named)", st == 303
      and "ous:admin" in urllib.parse.unquote_plus(_.get("Location", "")), (st, _))
st, _, _sc, body = req("GET", "/directory/kerberos", ALICE, cookie=aud)
check("auditor: Kerberos through the real agent (domain:read), no DC here: the KDCs and SPNs said why; the policy "
      "form greyed, no sign-in switch to send (neither domain:admin nor security:raise)", st == 200
      and "Ticket policy" in body and body.count("could not be read") >= 2 and greyed(body, "domain:admin")
      and not {"/directory/domain/kerberos/policy", "/security/kerberos"} & set(live_forms(body)),
      (st, live_forms(body), body[-1500:]))
# one site per console (2.1.8.68, 1.8.6.14): the views of other sites answer 404 through the real console, saying so
for path in ("/directory/sites", "/directory/sites/lan", "/federation", "/sites/lan", "/sites/ghost",
             "/networks?site=elsewhere", "/networks/options?site=elsewhere"):
    st, hd, _sc, body = req("GET", path, ALICE, cookie=aud)
    check(f"one site: {path} answers 404, saying this console shows only this site (no redirect)", st == 404
          and "This console shows only this site" in body and not hd.get("Location"), (st, body[-600:]))
st, _, _sc, body = req("GET", "/directory/kerberos", ALICE, cookie=aud)
check("...and the frame has no site selector", 'class="sitepick"' not in body and 'class="usermenu"' in body,
      body[:1500])
st, _, _sc, body = req("GET", "/directory/access", ALICE, cookie=aud)
check("auditor: Access through the real agent (domain:read), no DC here: why said on the page, no Add grant",
      st == 200 and "The grants could not be read" in body and "/directory/access/_new" not in body, (st, body[-800:]))
for path, form in (("/directory/grants/_new", {"name": "web-ops", "who": "ops", "where": "site-lan"}),
                   ("/directory/grants/web-ops", {"who": "ops", "where": "site-lan"}),
                   ("/directory/grants/web-ops/delete", {})):
    st, _, _sc, body = req("POST", path, POSTH, {"csrf": cookie_csrf(aud), **form}, cookie=aud)
    # covers: web:post.directory.grants._new web:post.directory.grants.* web:post.directory.grants.*.delete -
    check(f"auditor: {path} is refused by fabric-agent when held (groups:admin named)", st == 303
          and "groups:admin" in urllib.parse.unquote_plus(_.get("Location", "")), (st, _))
st, hd, _sc, body = req("GET", "/directory/machines", ALICE, cookie=aud)
check("the old Machines address answers with a redirect to Computers", st == 303
      and hd.get("Location") == "/directory/computers", (st, hd))

(st, hd, sc, body), _, _ = login(tamper="short")
short = cookie_val(sc, "__Host-webui")
st, *_ = req("GET", "/", ALICE, cookie=short)
check("a token about to expire is renewed (refresh grant), the session goes on", st == 200, st)
for r in REFRESH.values():
    r["roles"] = []                    # an administrator removed the user from every fabric group
st, hd, *_ = req("GET", "/", ALICE, cookie=short)
check("roles removed in Keycloak: at the next renewal the session ends", st == 303 and hd.get("Location") == "/login",
      (st, hd.get("Location")))

print("--- isolation")
def dexec(cmd):
    return subprocess.run(["docker", "exec", CWEBUI, "sh", "-c", cmd], capture_output=True, text=True)
check("container runs as uid 912", dexec("id -u").stdout.strip() == "912", dexec("id -u").stdout)
check("container has no capabilities", "CapEff:\t0000000000000000" in dexec("cat /proc/1/status").stdout)
check("container root filesystem is read-only", dexec("touch /app/x").returncode != 0)
check("container cannot write the agent mount", dexec("touch /agent/x").returncode != 0)
check("no Docker socket in the container", dexec("test -e /var/run/docker.sock").returncode != 0)
check("container cannot read host fabric config", dexec("test -e /fabric").returncode != 0)
probe = ("import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); "
         "s.sendall(b'GET /v1/zones HTTP/1.0\\r\\n\\r\\n'); print(s.recv(200).split(b'\\r\\n')[0].decode())")
r = subprocess.run(["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups", sys.executable, "-c", probe,
                    f"{W}/agent/agent.sock"], capture_output=True, text=True)
check("other users cannot reach the agent socket", "Permission denied" in r.stderr, r.stdout + r.stderr[-200:])
r = subprocess.run(["setpriv", "--reuid=913", f"--regid={UID}", "--clear-groups", sys.executable, "-c", probe,
                    f"{W}/agent/agent.sock"], capture_output=True, text=True)
check("agent rejects a wrong uid even with the right group (SO_PEERCRED)", "403" in r.stdout, r.stdout + r.stderr[-200:])
r = subprocess.run(["docker", "exec", CWEBUI, "python3", "-c", probe, "/agent/agent.sock"],
                   capture_output=True, text=True)
check("from the web UI container, a call without a sign-in token is refused (401)", "401" in r.stdout,
      r.stdout + r.stderr[-200:])

print("--- fabric-agent: permissions from the signed token (RBAC)")
CALL = ("import json,socket,sys,time; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); b=sys.argv[4].encode(); "
        "s.sendall(f'{sys.argv[2]} {sys.argv[3]} HTTP/1.0\\r\\nAuthorization: Bearer {sys.argv[5]}\\r\\n"
        "Content-Type: application/json\\r\\nContent-Length: {len(b)}\\r\\n\\r\\n'.encode()); "
        "time.sleep(float(sys.argv[6])); s.sendall(b); "
        "r=b''\nwhile True:\n c=s.recv(65536)\n if not c: break\n r+=c\n"
        "print(r.split(b'\\r\\n')[0].decode()); print(r.split(b'\\r\\n\\r\\n',1)[1].decode()[:300])")


def agent_call(method, path, user, roles, body=None, exp=300, pause=0.0):
    now = int(time.time())
    token = sign_jwt({"iss": ISSUER, "aud": "fabric-webui", "azp": "fabric-webui", "sub": "u1", "iat": now,
                      "exp": now + exp, "preferred_username": user, "roles": list(roles)})
    r = subprocess.run(["setpriv", f"--reuid={UID}", f"--regid={UID}", "--clear-groups", sys.executable, "-c", CALL,
                        f"{W}/agent/agent.sock", method, path, json.dumps(body or {}), token, str(pause)],
                       capture_output=True, text=True)
    return r.stdout + r.stderr[-300:]


out = agent_call("GET", "/v1/zones", "alice", AUDITOR_ROLES)
check("auditor token: may read zones", " 200 " in out, out)
# a refusal is sent only once the body is read: as http.client does, the headers first, the body a moment later
out = agent_call("POST", "/v1/dns-filter/fetch", "carol", AUDITOR_ROLES, {"name": "x"}, pause=0.5)
check("a refused POST whose body comes after its headers: the refusal arrives, never a broken pipe (403, dns:filter)",
      " 403 " in out and "dns:filter" in out and "Broken" not in out and "Error" not in out, out)
out = agent_call("GET", "/v1/host-groups", "carol", bundle_roles("fabric-pki-operator"), pause=0.5)
check("a refused GET that declares a body: it is read before the refusal, so it arrives (403, domain:read)",
      " 403 " in out and "domain:read" in out and "Broken" not in out and "Error" not in out, out)
out = agent_call("GET", "/v1/zones", "alice", AUDITOR_ROLES, pause=0.5)
check("...and an answered GET likewise (200)", " 200 " in out and "Error" not in out, out)
out = agent_call("DELETE", "/v1/zones", "alice", AUDITOR_ROLES, pause=0.5)
check("...and any other method: its body read, then refused (501, unsupported method)",
      " 501 " in out and "unsupported method" in out and "Error" not in out, out)
out = agent_call("POST", "/v1/zones/dynamic_zone_var/records", "carol", AUDITOR_ROLES,
                 {"actor": "carol", "type": "A", "name": "nope", "ip": "192.168.7.9"})
# covers: agent:post.zones.*.records -
check("auditor token: may not add a record (403, the permission named)", " 403 " in out and "dns:write" in out, out)
# covers: agent:post.zones.*.records.link -
out = agent_call("POST", "/v1/zones/dynamic_zone_var/records/link", "carol", AUDITOR_ROLES,
                 {"type": "CNAME", "index": 0, "name": "calibre", "link": "on"})
check("auditor token: may not link a record from the landing page (403, dns:write)", " 403 " in out and "dns:write" in out,
      out)
# covers: agent:post.domain.password-policy -
out = agent_call("POST", "/v1/domain/password-policy", "carol", AUDITOR_ROLES, {"minimum_length": 4})
check("auditor token: may not change the password policy (403, domain:admin)", " 403 " in out and "domain:admin" in out,
      out)
out = agent_call("POST", "/v1/domain/signin-suffix", "carol", AUDITOR_ROLES, {"action": "set", "suffix": "x.example.org"})
# covers: agent:post.domain.signin-suffix -
check("auditor token: may not change the sign-in suffixes (403, domain:admin)", " 403 " in out
      and "domain:admin" in out and "x.example.org" not in open(f"{W}/fabric/config/vars.yaml").read(), out)
out = agent_call("POST", "/v1/domain/password-policy", "carol", bundle_roles("fabric-equipment-operator"),
                 {"minimum_length": 4})
check("equipment operator token: may not change it either (domain:admin is the admins' only)",
      " 403 " in out and "domain:admin" in out, out)
out = agent_call("POST", "/v1/domain/password-policy", "alice", ADMIN_ROLES,
                 {"tier": "enterprise_admin", "lockout_minutes": 0})
check("refused even for a Directory Administrator: a tier's own password policy through the agent (400: set only on "
      "the host, 2.1.6.71), nothing changed",
      " 400 " in out and "only on the host" in out
      and "ad_tier_password_policies" not in open(f"{W}/fabric/config/vars.yaml").read(), out)
check("the domain's default policy is the Directory Administrators' alone: domain:admin is in no bundle but theirs",
      [b for b, perms in BUNDLES.items() if "domain:admin" in perms] == ["admin"])
out = agent_call("POST", "/v1/zones/dynamic_zone_var/records/link", "alice", ADMIN_ROLES,
                 {"type": "TXT", "index": 0, "name": "x", "link": "on"})
check("refused through the agent: linking a TXT record (400)", " 400 " in out and "only A, AAAA and CNAME" in out, out)
out = agent_call("POST", "/v1/zones", "carol", AUDITOR_ROLES, {"actor": "carol", "name": "home.lan"})
check("auditor token: may not add a zone (403, dns:write)", " 403 " in out and "dns:write" in out, out)
out = agent_call("POST", "/v1/zones/home.lan/delete", "carol", AUDITOR_ROLES, {"actor": "carol", "confirm": "home.lan"})
check("auditor token: may not remove a zone (403, dns:write)", " 403 " in out and "dns:write" in out, out)
out = agent_call("POST", "/v1/people", "carol", AUDITOR_ROLES, {"uid": "mallory", "first": "M", "last": "M",
                                                                "email": "m@x.test"})
# covers: agent:post.people -
check("auditor token: may not create people (403, people:create)", " 403 " in out and "people:create" in out, out)
out = agent_call("POST", "/v1/people/alice/reset", "carol", AUDITOR_ROLES)
# covers: agent:post.people.*.reset -
check("auditor token: may not reset a sign-in (403, people:reset)", " 403 " in out and "people:reset" in out, out)
for route, perm in (("disable", "people:disable"), ("enable", "people:disable"), ("delete", "people:remove"),
                    ("groups", "people:groups")):
    out = agent_call("POST", f"/v1/people/alice/{route}", "carol", AUDITOR_ROLES, {"confirm": "alice"})
    # covers: agent:post.people.*.disable agent:post.people.*.enable agent:post.people.*.delete agent:post.people.*.groups -
    check(f"auditor token: may not {route} a person (403, {perm})", " 403 " in out and perm in out, out)
# domain management (manual 1.6.12.17): each route refuses a token without its permission, naming it, before the DC
# is asked; what the DC then decides (the tiers, the grants, a group's managers) is tests/samba/domain.py's
PKI_ONLY = bundle_roles("fabric-pki-operator")                  # no domain:read
for method, path, roles, perm in (
        ("POST", "/v1/people/alice/edit", AUDITOR_ROLES, "people:edit"),
        ("POST", "/v1/people/alice/unlock", AUDITOR_ROLES, "people:reset"),
        ("POST", "/v1/groups", AUDITOR_ROLES, "groups:admin"),
        ("POST", "/v1/groups/ops/delete", bundle_roles("fabric-helpdesk"), "groups:admin"),
        ("POST", "/v1/groups/ops/managers", AUDITOR_ROLES, "groups:admin"),
        ("POST", "/v1/ous", bundle_roles("fabric-helpdesk"), "ous:admin"),
        ("POST", "/v1/ous/rename", AUDITOR_ROLES, "ous:admin"),
        ("POST", "/v1/ous/delete", AUDITOR_ROLES, "ous:admin"),
        ("POST", "/v1/machines/ws1/move", AUDITOR_ROLES, "machines:admin"),
        ("POST", "/v1/machines/ws1/type", AUDITOR_ROLES, "machines:admin"),
        ("POST", "/v1/machines/ws1/sites", AUDITOR_ROLES, "machines:admin"),
        ("POST", "/v1/machines/ws1/keytab", AUDITOR_ROLES, "machines:admin"),
        ("POST", "/v1/domain/kerberos/policy", bundle_roles("fabric-equipment-operator"), "domain:admin"),
        ("GET", "/v1/groups", PKI_ONLY, "domain:read"),
        ("GET", "/v1/groups/ops", PKI_ONLY, "domain:read"),
        ("GET", "/v1/ous", PKI_ONLY, "domain:read"),
        ("GET", "/v1/domain/kerberos", PKI_ONLY, "domain:read"),
        ("GET", "/v1/domain/kerberos/spns", PKI_ONLY, "domain:read"),
        ("GET", "/v1/pki/certs", ["fabric:status:read"], "pki:read"),
        ("GET", "/v1/pki/lifetimes", ["fabric:status:read"], "pki:read"),
        ("POST", "/v1/pki/lookup", ["fabric:status:read"], "pki:read"),
        ("POST", "/v1/pki/lifetimes", AUDITOR_ROLES, "pki:settings")):
    out = agent_call(method, path, "carol", roles, {"name": "x"})
    # covers: agent:post.people.*.edit agent:post.people.*.unlock agent:post.groups agent:post.groups.*.delete -
    # covers: agent:post.groups.*.managers agent:post.ous agent:post.ous.rename agent:post.ous.delete -
    # covers: agent:post.machines.*.move agent:post.machines.*.type agent:post.machines.*.sites -
    # covers: agent:post.machines.*.keytab agent:post.domain.kerberos.policy agent:get.groups agent:get.groups.* -
    # covers: agent:get.ous agent:get.domain.kerberos agent:get.domain.kerberos.spns -
    # covers: agent:get.pki.certs agent:get.pki.lifetimes agent:post.pki.lookup agent:post.pki.lifetimes -
    check(f"{method} {path} refused by fabric-agent without {perm} (403, named)", " 403 " in out and perm in out, out)
out = agent_call("POST", "/v1/machines/ws1/move", "carol", ["fabric:machines:admin"], {"path": "machines"})
check("moving a computer needs ous:admin as well as machines:admin (refused, named)", " 400 " in out and "ous:admin" in out,
      out)
for method, path in (("POST", "/v1/groups/ops/members"), ("POST", "/v1/account/password"),
                     ("GET", "/v1/account/groups")):
    out = agent_call(method, path, "carol", ["fabric:status:read"], {"action": "add", "member": "bob", "current": "a1",
                                                                     "new": "b2"})
    # covers: agent:post.groups.*.members agent:post.account.password agent:get.account.groups -
    check(f"{method} {path}: any signed-in person passes the gate and the DC decides (none here: 400, saying so)",
          " 403 " not in out and " 400 " in out, out)
out = agent_call("POST", "/v1/jobs/images", "carol", AUDITOR_ROLES, {"action": "update", "service": "nginx"})
# covers: agent:post.jobs.images -
check("auditor token: may not update an image (403, images:update)", " 403 " in out and "images:update" in out, out)
out = agent_call("POST", "/v1/jobs/doctor", "carol", AUDITOR_ROLES)
job = json.loads(out.split("\n", 1)[1]).get("id", "") if " 200 " in out else ""
# covers: agent:post.jobs.doctor +
check("auditor token: may run doctor as a job (status:read): an id comes back", bool(job), out)
out = agent_call("GET", f"/v1/jobs/{job}", "carol", AUDITOR_ROLES)
# covers: agent:get.jobs.* +
check("...and read it back (running, done or failed: it is theirs)", " 200 " in out and '"kind": "doctor"' in out, out)
out = agent_call("GET", f"/v1/jobs/{job}", "alice", ADMIN_ROLES)
# covers: agent:get.jobs.* -
check("refused: another person's job, even an admin's request (no such job)", " 400 " in out and "no such job" in out,
      out)
out = agent_call("GET", "/v1/images", "carol", AUDITOR_ROLES)
check("auditor token: may read the image status (status:read)", " 200 " in out, out)
for route, perm in (("delete", "people:remove"), ("groups", "people:groups")):
    out = agent_call("POST", f"/v1/people/alice/{route}", "carol", bundle_roles("fabric-helpdesk"), {"confirm": "alice"})
    check(f"helpdesk token: may not {route} a person (403, {perm}: admins only)", " 403 " in out and perm in out, out)
out = agent_call("POST", "/v1/radius/clients", "carol", AUDITOR_ROLES, {"name": "evil", "address": "192.168.7.66"})
# covers: agent:post.radius.clients -
check("auditor token: may not add a RADIUS client (403, radius:admin)", " 403 " in out and "radius:admin" in out, out)
out = agent_call("POST", "/v1/radius/clients", "carol", bundle_roles("fabric-network-operator"),
                 {"name": "evil", "address": "192.168.7.66"})
out2 = agent_call("POST", "/v1/radius/people", "carol", AUDITOR_ROLES, {"group": "directory-admins"})
# covers: agent:post.radius.people -
check("auditor token: may not map a group for network logins (403, radius:admin)",
      " 403 " in out2 and "radius:admin" in out2, out2)
check("network operator token: may not add a RADIUS client either (802.1X is equipment operators')",
      " 403 " in out and "radius:admin" in out, out)
# DNS and PKI routes: each refuses a token without its permission, naming it; nothing changes
DNS_ONLY = ("fabric:dns:read",)                      # a person granted only dns:read
PKI_OPS = bundle_roles("fabric-pki-operator")        # no dns:read
out = agent_call("GET", "/v1/zones", "carol", AUDITOR_ROLES)
# covers: agent:get.zones +
check("auditor token: GET /v1/zones lists the zones", " 200 " in out and '"key": "dynamic_zone_var"' in out, out)
for path, roles, perm, ids in (("/v1/zones", PKI_OPS, "dns:read", "agent:get.zones"),
                               ("/v1/zones/dynamic_zone_var", PKI_OPS, "dns:read", "agent:get.zones.*"),
                               ("/v1/reverse-zones", PKI_OPS, "dns:read", "agent:get.reverse-zones"),
                               ("/v1/tsig", PKI_OPS, "dns:read", "agent:get.tsig"),
                               ("/v1/pki/ca", DNS_ONLY, "pki:read", "agent:get.pki.ca"),
                               ("/v1/pki/issued", DNS_ONLY, "pki:read", "agent:get.pki.issued"),
                               ("/v1/pki/acme", DNS_ONLY, "pki:read", "agent:get.pki.acme"),
                               ("/v1/cert-warnings", DNS_ONLY, "status:read", "agent:get.cert-warnings"),
                               ("/v1/job-runs", DNS_ONLY, "status:read", "agent:get.job-runs"),
                               ("/v1/endpoints", DNS_ONLY, "endpoints:read", "agent:get.endpoints")):
    out = agent_call("GET", path, "carol", roles)
    # covers: agent:get.zones agent:get.zones.* agent:get.reverse-zones agent:get.tsig agent:get.pki.ca -
    # covers: agent:get.pki.issued agent:get.pki.acme agent:get.cert-warnings agent:get.job-runs agent:get.endpoints -
    check(f"refused: GET {path} without {perm} ({ids}): 403, the permission named",
          " 403 " in out and f"you need the permission {perm}" in out, out)
out = agent_call("GET", "/v1/job-runs", "carol", AUDITOR_ROLES)
# covers: agent:get.job-runs +
check("auditor token: GET /v1/job-runs answers the jobs, or why systemd could not be asked (status:read)",
      " 200 " in out and '"jobs"' in out and '"error"' in out, out)
out = agent_call("GET", "/v1/reminders", "carol", AUDITOR_ROLES)
check("auditor token: GET /v1/reminders answers a list (status:read)", " 200 " in out and out.split("\n", 1)[1].startswith("["),
      out)
out = agent_call("GET", "/v1/reminders", "carol", ("fabric:dns:read",))
# covers: agent:get.reminders -
check("refused: GET /v1/reminders without status:read (403, the permission named)",
      " 403 " in out and "you need the permission status:read" in out, out)

# ---- the API for other products (manual 1.3.3.3): /api/v1/… on the console's own server, a product's client's
# access token in place of a session, verified by fabric-agent as a client's and never as a person's. No DC runs
# here, so a call that passes every other check is refused at the last one (fail closed); a client made, its real
# token and the grant are tests/keycloak's and tests/samba/grants.py's.
API_FROM = {**ALICE, "X-Real-IP": "192.168.7.77"}


def client_token(name="pxe", roles=("fabric:dhcp:read",), **claims):
    now = int(time.time())
    return sign_jwt({"iss": ISSUER, "typ": "Bearer", "azp": f"client-{name}", "sub": "sa1", "iat": now,
                     "exp": now + 300, "preferred_username": f"service-account-client-{name}",
                     "roles": list(roles), **claims})


def api(method, path, token=None, body=None, headers=API_FROM):
    """A product's call through the door: (status, the JSON answer, the answer's Content-Type)."""
    h = dict(headers)
    if token:
        h["Authorization"] = f"Bearer {token}"
    if body is not None:
        h["Content-Type"] = "application/json"
    c = UConn("x")
    c.request(method, path, body=json.dumps(body) if body is not None else None, headers=h)
    r = c.getresponse()
    raw = r.read().decode()
    try:
        return r.status, json.loads(raw), r.getheader("Content-Type")
    except ValueError:
        return r.status, raw[:200], r.getheader("Content-Type")


# covers: web:get.api.* web:post.api.* -
st, out, ctype = api("GET", "/api/v1/version")
check("the door, no token: 401 in JSON, said; nothing is asked of fabric-agent as a person",
      st == 401 and "no token" in out["error"] and ctype == "application/json", (st, out, ctype))
st, out, _ = api("GET", "/api/v1/version", headers={"X-Real-IP": "192.168.7.77"})
check("...without the client certificate the console requires: 403 in JSON",
      st == 403 and "client certificate" in out["error"], (st, out))
now = int(time.time())
person = sign_jwt({"iss": ISSUER, "aud": "fabric-webui", "azp": "fabric-webui", "sub": "u1", "iat": now,
                   "exp": now + 300, "preferred_username": "alice", "roles": list(ADMIN_ROLES)})
st, out, _ = api("GET", "/api/v1/version", person)
check("refused: a person's ID token on /api/ (401: not an access token), an administrator's included",
      st == 401 and "not an access token" in out["error"], (st, out))
st, out, _ = api("GET", "/api/v1/version", sign_jwt({
    "iss": ISSUER, "typ": "Bearer", "azp": "fabric-webui", "sub": "u1", "iat": now, "exp": now + 300,
    "preferred_username": "alice", "roles": list(ADMIN_ROLES)}))
check("refused: a person's access token of the console's own client (401: not issued to a client)",
      st == 401 and "not issued to a client" in out["error"], (st, out))
st, out, _ = api("GET", "/api/v1/version", client_token(azp="app-proxmox",
                                                         preferred_username="service-account-app-proxmox"))
check("refused: the token of a single sign-on app, which is no client (401)",
      st == 401 and "not issued to a client" in out["error"], (st, out))
st, out, _ = api("GET", "/api/v1/version", client_token(preferred_username="alice"))
check("refused: a person's token got through a client's Keycloak client (401: not a client's own token)",
      st == 401 and "not a client's own token" in out["error"], (st, out))
st, out, _ = api("GET", "/api/v1/version", client_token(iss="https://sso.test/realms/other"))
check("refused: a token of another realm (401: issuer mismatch)", st == 401 and "issuer mismatch" in out["error"],
      (st, out))
st, out, _ = api("GET", "/api/v1/version", client_token(exp=now - 600))
check("refused: an expired token (401)", st == 401 and "token expired" in out["error"], (st, out))
h, p_, s_ = client_token().split(".")
forged = b64u(json.dumps({"iss": ISSUER, "typ": "Bearer", "azp": "client-pxe", "exp": now + 300,
                          "roles": ["fabric:dhcp:write"]}).encode())
st, out, _ = api("GET", "/api/v1/version", f"{h}.{forged}.{s_}")
check("refused: a token whose claims were changed after signing (401: bad signature)",
      st == 401 and "bad token signature" in out["error"], (st, out))
for path, why in (("/api/v1/zones", "a route with a permission the client could never hold"),
                  ("/api/v1/people", "people"), ("/api/v1/ipam/scan", "scans"), ("/api/v1/audit", "the audit log")):
    st, out, _ = api("GET", path, client_token(roles=tuple(ADMIN_ROLES)))
    check(f"refused: GET {path} is not marked for clients ({why}): 403, whatever roles the token carries",
          st == 403 and "not open to products' clients" in out["error"], (st, out))
for path, body in (("/api/v1/apply", {}), ("/api/v1/networks/lan/block", {"number": "3"}),
                   ("/api/v1/networks/lan/access/guest", {"dns": "allow"}), ("/api/v1/ipam/sync", {}),
                   ("/api/v1/ipam/classes", {"action": "add"}), ("/api/v1/pending/networks/apply", {}),
                   ("/api/v1/tsig", {"name": "x"}), ("/api/v1/pki/sign", {})):
    st, out, _ = api("POST", path, client_token(roles=("fabric:dhcp:read", "fabric:dhcp:write")), body)
    check(f"refused: POST {path} is never a client's (403), nothing run",
          st == 403 and "not open to products' clients" in out["error"], (st, out))
st, out, _ = api("GET", "/api/v1/networks", client_token(roles=()))
check("refused: a marked route whose permission the client lacks (403, the permission named)",
      st == 403 and out["error"] == "you need the permission dhcp:read", (st, out))
st, out, _ = api("POST", "/api/v1/networks/lan/subnets", client_token(), {"vlan": "10", "cidr": "10.9.0.0/24"})
check("...a change with dhcp:read alone: 403, dhcp:write named",
      st == 403 and out["error"] == "you need the permission dhcp:write", (st, out))
st, out, _ = api("GET", "/api/v1/version", client_token())
check("a call that passes every check but the directory's: refused (503, said) while no DC can be asked whether the "
      "client still exists (fail closed)", st == 503 and "directory cannot be asked" in out["error"], (st, out))
st, out, _ = api("GET", "/api/v2/version", client_token())
st2, out2, _ = api("GET", "/api/v1/../v1/version", client_token())
check("a path that is not /api/v1/<route>: 404, not passed on", st == 404 and st2 == 404, (st, out, st2, out2))
st, hd, _, body = req("GET", "/dns/zones", {**ALICE, "Authorization": f"Bearer {client_token()}"})
check("a client's token on a page opens nothing: the console asks for a sign-in (303 to /login)",
      st == 303 and hd.get("Location") == "/login", (st, hd.get("Location")))
c = UConn("x")
c.request("POST", "/api/v1/networks/lan/subnets", body=b"x" * (64 * 1024 + 1),
          headers={**API_FROM, "Authorization": f"Bearer {client_token()}", "Content-Type": "application/json"})
r = c.getresponse()
check("a body over 64 KiB: 400, never passed on", r.status == 400 and "too large" in r.read().decode(), r.status)
api_audit = [ln for ln in open(f"{W}/fabric/archive/audit.log").read().splitlines() if "API_CALL" in ln]
check("each call of a verified client is one audit line: the client, the path, the address it came from, the status; "
      "a call whose token was refused names no client and is not one",
      any("User: client:pxe (api) | Action: API_CALL | GET /v1/networks from=192.168.7.77 status=403" in ln
          for ln in api_audit)
      and any("POST /v1/apply from=192.168.7.77 status=403" in ln for ln in api_audit)
      and any("GET /v1/version from=192.168.7.77 status=503" in ln for ln in api_audit)
      and not any("alice" in ln or "app-proxmox" in ln for ln in api_audit), api_audit[-6:])
seen = [api("GET", "/api/v1/zones", client_token("flood"))[0] for _ in range(125)]
check("the limit: a client's 121st call within a minute is 429, said; another client is not held by it",
      seen[:120] == [403] * 120 and set(seen[120:]) == {429}
      and api("GET", "/api/v1/zones", client_token("calm"))[0] == 403, (seen[:3], seen[118:]))
st, out, _ = api("GET", "/api/v1/zones", client_token("flood"))
check("...and it says the number", st == 429 and "120 a minute" in out["error"], (st, out))
for path in ("/v1/host-groups", "/v1/sudo"):
    out = agent_call("GET", path, "carol", PKI_OPS)
    # covers: agent:get.host-groups agent:get.sudo -
    check(f"refused: GET {path} without domain:read (403, the permission named)",
          " 403 " in out and "you need the permission domain:read" in out, out)
for path, perm in (("/v1/host-groups", "machines:admin"), ("/v1/host-groups/web/members", "machines:admin"),
                   ("/v1/host-groups/web/delete", "machines:admin"), ("/v1/sudo", "sudo:admin"),
                   ("/v1/sudo/r/delete", "sudo:admin")):
    out = agent_call("POST", path, "carol", AUDITOR_ROLES, {"name": "web", "action": "add", "machine": "ws1"})
    # covers: agent:post.host-groups agent:post.host-groups.*.members agent:post.host-groups.*.delete -
    # covers: agent:post.sudo agent:post.sudo.*.delete -
    check(f"auditor token: may not change host groups or sudo rules, POST {path} (403, {perm})",
          " 403 " in out and perm in out, out)
# Apply per page (manual 1.8.6.5) through the real socket and tokens: a person's own changes; holding one needs the
# change's own permission; the host's pages and their changes against a real DC are tests/samba/domain.py's
out = agent_call("POST", "/v1/pending/hold", "carol", AUDITOR_ROLES, {"route": "machines/ws1/disable", "body": {}})
check("auditor token: holding a machine's change refused (400, machines:admin named), nothing held",
      " 400 " in out and "machines:admin" in out
      and agent_call("GET", "/v1/pending", "carol", AUDITOR_ROLES).count('"pending"') == 0, out)
out = agent_call("POST", "/v1/pending/hold", "alice", ADMIN_ROLES, {"route": "machines/ws1/disable", "body": {}})
check("admin token: a machine's change refused when held without a DC to read the machine (400, why said: fail "
      "closed), nothing held", " 400 " in out and "no domain controller set up" in out
      and '"pending": 1' not in agent_call("GET", "/v1/pending", "alice", ADMIN_ROLES), out)
out = agent_call("POST", "/v1/pending/hold", "alice", ADMIN_ROLES,
                 {"route": "domain/password-policy", "body": {"minimum_length": 14}})
check("admin token: the password policy held on Policies (the agent decides the page; its version fabric's setting)",
      " 200 " in out and '"page": "policies"' in out, out)
out = agent_call("GET", "/v1/pending", "carol", AUDITOR_ROLES)
check("another person's token sees none of it", " 200 " in out and '"pending": 1' not in out, out)
out = agent_call("GET", "/v1/pending/policies", "alice", ADMIN_ROLES)
check("...its owner's does, with the change in a sentence", '"what": "Change the password policy"' in out, out)
out = agent_call("POST", "/v1/pending/policies/discard", "alice", ADMIN_ROLES)
check("...and discards it", '"dropped": 1' in out, out)
out = agent_call("GET", "/v1/account", "carol", ())
# covers: agent:get.account -
check("a token with no fabric role reaches My account's read (any sign-in); refused by the DC's absence here, said "
      "(400, fail closed)", " 400 " in out and "no domain controller set up" in out, out)
out = agent_call("POST", "/v1/account/groups/lab/members", "carol", (), {"action": "add", "member": "sam"})
# covers: agent:post.account.groups.*.members -
check("refused: a member change from My account done at once (it waits for Apply; without a DC here: 400)",
      " 400 " in out, out)
out = agent_call("GET", "/v1/sites", "carol", AUDITOR_ROLES)
check("GET /v1/sites: an auditor's token reads it (domain:read); without a DC the sites are empty and the error says "
      "why (200)", " 200 " in out and '"sites": []' in out, out)
out = agent_call("GET", "/v1/sites/tree", "carol", ())
# covers: agent:get.sites.tree +
check("GET /v1/sites/tree: any sign-in reads it (session: the selector is everyone's); no DC and no site name "
      "here: no site, the error saying why (200)", " 200 " in out and '"site": ""' in out and '"tree": []' in out
      and "could not be read" in out, out)
out = agent_call("GET", "/v1/sites/tree", "carol", (), exp=-60)
# covers: agent:get.sites.tree -
check("refused: GET /v1/sites/tree with an expired token (401: the selector needs a sign-in)", " 401 " in out, out)
out = agent_call("GET", "/v1/sites", "carol", PKI_ONLY)
# covers: agent:get.sites -
check("refused: GET /v1/sites without domain:read (403, the permission named)", " 403 " in out
      and "domain:read" in out, out)
for path in ("/v1/machines", "/v1/machines/ws1"):
    out = agent_call("GET", path, "carol", AUDITOR_ROLES)
    check(f"GET {path}: an auditor's token passes (domain:read); without a DC here refused (400, saying so)",
          " 400 " in out and " 403 " not in out, out)
    out = agent_call("GET", path, "carol", PKI_ONLY)
    # covers: agent:get.machines agent:get.machines.* -
    check(f"refused: GET {path} without domain:read (403, the permission named)",
          " 403 " in out and "domain:read" in out, out)
for path, roles, ids in (("/v1/people/jim", AUDITOR_ROLES, "agent:get.people.*"),
                         ("/v1/directory", AUDITOR_ROLES, "agent:get.directory")):
    out = agent_call("GET", path, "carol", roles)
    check(f"{ids}: an auditor's token reads it ({'people:read' if 'people' in path else 'domain:read'}); without a "
          "DC here the person is refused (400) and the Overview answers without the DC's facts",
          (" 400 " in out and "no domain controller set up" in out) if "people" in path
          else (" 200 " in out and '"level": "", "dcs": []' in out), out)     # (CALL prints 300 characters)
    out = agent_call("GET", path, "carol", ())
    # covers: agent:get.people.* agent:get.directory -
    check(f"refused: {path} with a token that has no fabric role (403, the permission named)",
          " 403 " in out and ("people:read" in out or "domain:read" in out), out)
out = agent_call("GET", "/v1/pending/nowhere", "alice", ADMIN_ROLES)
check("refused: a page that holds nothing (404)", " 404 " in out, out)
out = agent_call("POST", "/v1/pending/hold", "alice", ADMIN_ROLES, {"route": "vault/rotate", "body": {}})
check("refused: a change that is done at once is never held (the vault's)", " 400 " in out and "not held" in out, out)
out = agent_call("GET", "/v1/zones/nope", "alice", ADMIN_ROLES)
# covers: agent:get.zones.* -
check("refused: a zone that does not exist (400, unknown zone)", " 400 " in out and "unknown zone" in out, out)
vt = open(f"{W}/fabric/config/vars.yaml").read()
issued_ledger = f"{W}/fabric/archive/issued-certs.jsonl"
ledger_before = open(issued_ledger).read() if os.path.exists(issued_ledger) else ""
csr_pem = open(f"{W}/dev.csr").read()
for path, body_, roles, perm, ids in (
        ("/v1/pki/sign", {"csr": csr_pem, "days": 30}, AUDITOR_ROLES, "pki:sign", "agent:post.pki.sign"),
        ("/v1/pki/issue", {"cn": "x.lan.test", "key_type": "RSA-2048", "days": 30}, AUDITOR_ROLES, "pki:issue",
         "agent:post.pki.issue"),
        ("/v1/pki/convert", {"cert": sso_pem, "key": sso_key}, AUDITOR_ROLES, "pki:issue", "agent:post.pki.convert"),
        ("/v1/pki/revoke", {"target": "sso.test"}, AUDITOR_ROLES, "pki:revoke", "agent:post.pki.revoke"),
        ("/v1/pki/describe-csr", {"csr": csr_pem}, DNS_ONLY, "pki:read", "agent:post.pki.describe-csr"),
        ("/v1/tsig/acme-nas/rotate", {}, AUDITOR_ROLES, "tsig:manage", "agent:post.tsig.*.rotate"),
        ("/v1/tsig/acme-nas/delete", {}, AUDITOR_ROLES, "tsig:manage", "agent:post.tsig.*.delete"),
        ("/v1/devices/printer/certs", {"sha256": "aa" * 32}, AUDITOR_ROLES, "pki:link-device",
         "agent:post.devices.*.certs")):
    out = agent_call("POST", path, "carol", roles, body_)
    # covers: agent:post.pki.sign agent:post.pki.issue agent:post.pki.convert agent:post.pki.revoke -
    # covers: agent:post.pki.describe-csr agent:post.tsig.*.rotate agent:post.tsig.*.delete agent:post.devices.*.certs -
    check(f"refused: POST {path} without {perm} ({ids}): 403, the permission named, nothing changed",
          " 403 " in out and f"you need the permission {perm}" in out
          and open(f"{W}/fabric/config/vars.yaml").read() == vt
          and (open(issued_ledger).read() if os.path.exists(issued_ledger) else "") == ledger_before, out)
out = agent_call("GET", "/v1/nope", "alice", ADMIN_ROLES)
check("a route that is not in the permission table is refused even for the admin", " 403 " in out, out)
out = agent_call("GET", "/v1/zones", "alice", ADMIN_ROLES, exp=-600)
check("an expired token is refused (401)", " 401 " in out, out)
out = agent_call("POST", "/v1/zones/dynamic_zone_var/records", "alice", ADMIN_ROLES,
                 {"actor": "mallory", "type": "A", "name": "rbac-probe", "ip": "192.168.7.9"})
audit_tail = open(f"{W}/fabric/archive/audit.log").read().splitlines()[-1] if os.path.exists(
    f"{W}/fabric/archive/audit.log") else ""
check("the audit log names the token's user, not the actor the request claims",
      " 200 " in out and "alice" in audit_tail and "mallory" not in audit_tail, (out, audit_tail))

print("--- DHCP, DNS filter, 802.1X, vault and images through the console (the real agent, the real vars.yaml)")
VARS = f"{W}/fabric/config/vars.yaml"
SECRETS = f"{W}/fabric/config/fabric-secrets.yml"


def vars_now():
    return open(VARS).read()


def secrets_now():
    return open(SECRETS).read() if os.path.exists(SECRETS) else ""


def vars_key(key):
    import yaml
    return yaml.safe_load(vars_now()).get(key)


def web_post(path, form, sess, token):
    """A console form: its status, the Location it sends back (decoded) and its body."""
    st, hd, _, body = req("POST", path, POSTH, {"csrf": token, **form}, cookie=sess)
    return st, urllib.parse.unquote_plus(hd.get("Location", "")), body


(st, hd, sc, body), _, _ = login()
adm = cookie_val(sc, "__Host-webui")
acsrf = cookie_csrf(adm)


def fresh(roles=tuple(ADMIN_ROLES)):
    """A new sign-in with these roles: its session cookie and CSRF token (vault changes need one under 5 minutes)."""
    (_st, _hd, set_cookie, _body), _, _ = login(roles=tuple(roles))
    cookie = cookie_val(set_cookie, "__Host-webui")
    return cookie, cookie_csrf(cookie)


aud, aud_csrf = fresh(AUDITOR_ROLES)
# Every change below runs fabric's apply. This test install has no deployment to apply to: the apply must fail here,
# so nothing is deployed and the host firewall is never touched (post_dhcp refreshes it only after an apply that worked).
# One apply asked for first, from the console's Apply, so the check below has an apply to judge.
agent_call("POST", "/v1/apply", "alice", ADMIN_ROLES, {})
applies = [ln for ln in open(f"{W}/fabric/archive/audit.log").read().splitlines() if "Action: APPLY" in ln]
SAFE = bool(applies) and all("exit=0" not in ln for ln in applies)
check("this test install cannot apply (no deployment): the changes below are saved, never deployed to this host",
      SAFE, applies[-3:])

# ---- the pages: each refused without its read permission, the permission named
for path, roles, perm, ident in (("/kea", PKI_OPS, "dhcp:read", "web:get.kea"),
                                 ("/8021x", netops, "radius:read", "web:get.8021x"),
                                 ("/secrets", bundle_roles("fabric-helpdesk"), "vault:status", "web:get.secrets"),
                                 ("/dns-filter", AUDITOR_ROLES, "dns:querylog", "web:get.dns-filter")):
    (st, hd, sc, body), _, _ = login(roles=tuple(roles))
    st, _, _, body = req("GET", path, ALICE, cookie=cookie_val(sc, "__Host-webui"))
    # (the DNS filter without dns:filter or dns:querylog: neither its lists nor its query log, so the page is refused)
    # covers: web:get.kea web:get.8021x web:get.secrets web:get.dns-filter -
    check(f"refused: the {path} page without {perm} ({ident}): 403, the permission named",
          st == 403 and perm in body, (st, body[:300]))
st, _, _, body = req("GET", "/dns-filter", ALICE, cookie=adm)
# covers: web:get.dns-filter agent:get.dns-filter +
check("DNS filter tab: the filter off on this host, how to turn it on (dns_filter in vars.yaml)",
      st == 200 and "The DNS filter is off" in body and "dns_filter: bind" in body, (st, body[:300]))

# ---- the agent's read routes: what each returns, and each refused without its permission
out = agent_call("GET", "/v1/images", "alice", ADMIN_ROLES)
# covers: agent:get.images +
check("admin token: GET /v1/images answers with the image rows (none: no service is installed on this test host)",
      " 200 " in out and out.split("\n", 1)[1].strip().startswith("["), out)
for path, want, ident in (("/v1/radius/guides", '"windows"', "agent:get.radius.guides"),
                          ("/v1/vault", '"reachable"', "agent:get.vault"),
                          ("/v1/vault/devices", '"disks"', "agent:get.vault.devices"),
                          ("/v1/vault/slots", '"pi-core"', "agent:get.vault.slots")):
    out = agent_call("GET", path, "alice", ADMIN_ROLES)
    # covers: agent:get.radius.guides agent:get.vault agent:get.vault.devices agent:get.vault.slots +
    check(f"admin token: GET {path} answers ({ident})", " 200 " in out and want in out, out)
for path, roles, perm, ident in (("/v1/dhcp", PKI_OPS, "dhcp:read", "agent:get.dhcp"),
                                 ("/v1/dns-filter", AUDITOR_ROLES, "dns:filter", "agent:get.dns-filter"),
                                 ("/v1/images", DNS_ONLY, "status:read", "agent:get.images"),
                                 ("/v1/radius", netops, "radius:read", "agent:get.radius"),
                                 ("/v1/radius/guides", netops, "radius:read", "agent:get.radius.guides"),
                                 ("/v1/vault", PKI_OPS, "vault:status", "agent:get.vault"),
                                 ("/v1/vault/devices", PKI_OPS, "vault:status", "agent:get.vault.devices"),
                                 ("/v1/vault/slots", PKI_OPS, "vault:status", "agent:get.vault.slots")):
    out = agent_call("GET", path, "carol", roles)
    # covers: agent:get.dhcp agent:get.dns-filter agent:get.images agent:get.radius agent:get.radius.guides -
    # covers: agent:get.vault agent:get.vault.devices agent:get.vault.slots -
    check(f"refused: GET {path} without {perm} ({ident}): 403, the permission named",
          " 403 " in out and f"you need the permission {perm}" in out, out)

# ---- the agent's change routes: each refused without its permission, nothing changed
vt, st_before = vars_now(), secrets_now()
for path, roles, perm in (("/v1/dhcp/on", AUDITOR_ROLES, "dhcp:write"), ("/v1/dhcp/off", AUDITOR_ROLES, "dhcp:write"),
                          ("/v1/dhcp/reservations", AUDITOR_ROLES, "dhcp:write"),
                          ("/v1/dhcp/reservations/02:00:00:00:00:01/delete", AUDITOR_ROLES, "dhcp:write"),
                          ("/v1/dhcp/subnets", AUDITOR_ROLES, "dhcp:write"),
                          ("/v1/dhcp/subnets/update", AUDITOR_ROLES, "dhcp:write"),
                          ("/v1/dhcp/subnets/delete", AUDITOR_ROLES, "dhcp:write"),
                          ("/v1/dhcp/options", AUDITOR_ROLES, "dhcp:write"),
                          ("/v1/dhcp/options/delete", AUDITOR_ROLES, "dhcp:write"),
                          ("/v1/dhcp/classes", AUDITOR_ROLES, "dhcp:write"),
                          ("/v1/dhcp/classes/pxe/delete", AUDITOR_ROLES, "dhcp:write"),
                          ("/v1/dns-filter/lists", AUDITOR_ROLES, "dns:filter"),
                          ("/v1/dns-filter/lists/delete", AUDITOR_ROLES, "dns:filter"),
                          ("/v1/dns-filter/rules", AUDITOR_ROLES, "dns:filter"),
                          ("/v1/dns-filter/rules/delete", AUDITOR_ROLES, "dns:filter"),
                          ("/v1/dns-filter/upstreams", AUDITOR_ROLES, "dns:filter"),
                          ("/v1/dns-filter/groups/delete", AUDITOR_ROLES, "dns:filter"),
                          ("/v1/dns-filter/safe-search", AUDITOR_ROLES, "dns:filter"),
                          ("/v1/dns-filter/fetch", AUDITOR_ROLES, "dns:filter"),
                          ("/v1/dns-filter/querylog", netops, "dns:querylog"),
                          ("/v1/radius/clients/switch1/rotate", AUDITOR_ROLES, "radius:admin"),
                          ("/v1/radius/clients/switch1/delete", AUDITOR_ROLES, "radius:admin"),
                          ("/v1/radius/people/site-lan/delete", AUDITOR_ROLES, "radius:admin"),
                          ("/v1/vault/slots/s1/test", AUDITOR_ROLES, "vault:unlock"),
                          ("/v1/vault/slots/s1/remove", AUDITOR_ROLES, "vault:unlock")):
    out = agent_call("POST", path, "carol", roles, {"name": "x", "group": "", "subnet": "10.9.0.0/24"})
    # covers: agent:post.dhcp.reservations agent:post.dhcp.reservations.*.delete agent:post.dhcp.subnets -
    # covers: agent:post.dhcp.subnets.update agent:post.dhcp.subnets.delete agent:post.dhcp.options -
    # covers: agent:post.dhcp.options.delete agent:post.dhcp.classes agent:post.dhcp.classes.*.delete -
    # covers: agent:post.dns-filter.lists.delete agent:post.dns-filter.rules agent:post.dns-filter.rules.delete -
    # covers: agent:post.dns-filter.upstreams agent:post.dns-filter.groups.delete agent:post.dns-filter.safe-search -
    # covers: agent:post.dns-filter.fetch agent:post.dns-filter.querylog agent:post.radius.clients.*.rotate -
    # covers: agent:post.radius.clients.*.delete agent:post.radius.people.*.delete agent:post.vault.slots.*.test -
    # covers: agent:post.vault.slots.*.remove -
    check(f"refused: POST {path} without {perm}: 403, the permission named, nothing changed",
          " 403 " in out and f"you need the permission {perm}" in out and vars_now() == vt
          and secrets_now() == st_before, out)

# ---- the Kea tab (manual 1.10.2.5): DHCP stays off on this host (settings kept from an earlier turn-on: an interface
# and a first subnet); its settings are edited all the same
open(VARS, "a").write("dhcp:\n  interfaces: [eth0]\n  subnets:\n  - {subnet: 10.29.0.0/24, pools: [10.29.0.100 - 10.29.0.150]}\n")
st, loc, _ = web_post("/kea/subnets", {"network": "10.30.0.0/24", "name": "lab", "vlan": "30", "router": "10.30.0.1",
                                       "pools": "10.30.0.100 - 10.30.0.150", "notes": "the lab bench"}, adm, acsrf)
subs = {s["subnet"]: s for s in ((vars_key("dhcp") or {}).get("subnets") or [])}
lab = subs.get("10.30.0.0/24", {})
# covers: web:post.kea.subnets agent:post.dhcp.subnets +
check("Kea tab: add a subnet -> saved with its name, VLAN, router, pool, notes and an id, said so",
      SAFE and st == 303 and "Subnet 10.30.0.0/24 (lab) added." in loc and lab.get("name") == "lab"
      and lab.get("vlan") == 30 and lab.get("pools") == ["10.30.0.100 - 10.30.0.150"] and lab.get("id"), (loc, subs))
vt = vars_now()
for form, why in (({"network": "10.31.0.0/24", "name": "lab"}, "unique"),):
    st, loc, _ = web_post("/kea/subnets", form, adm, acsrf)
    # covers: web:post.kea.subnets agent:post.dhcp.subnets -
    check(f"Kea tab: a subnet refused ({why}): said why, nothing saved",
          st == 303 and "err=" in loc and why in loc and vars_now() == vt, loc)
st, loc, _ = web_post("/kea/subnets/update", {"subnet": "lab", "name": "lab", "vlan": "30", "router": "10.30.0.1",
                                              "notes": "moved to bench 2",
                                              "add_pools": "10.30.0.200 - 10.30.0.210"}, adm, acsrf)
lab = {s["subnet"]: s for s in vars_key("dhcp")["subnets"]}.get("10.30.0.0/24", {})
# covers: web:post.kea.subnets.update agent:post.dhcp.subnets.update +
check("Kea tab: change a subnet -> notes and pools saved, the id kept",
      st == 303 and "Subnet 10.30.0.0/24 saved." in loc and lab.get("notes") == "moved to bench 2"
      and "10.30.0.200 - 10.30.0.210" in lab.get("pools", []), (loc, lab))
vt = vars_now()
st, loc, _ = web_post("/kea/subnets/update", {"subnet": "lab", "name": "lab", "vlan": "30",
                                              "router": "10.30.0.1", "notes": "moved to bench 2",
                                              "remove_pools": "10.30.0.1 - 10.30.0.9"}, adm, acsrf)
# covers: web:post.kea.subnets.update agent:post.dhcp.subnets.update -
check("Kea tab: removing a pool the subnet does not have is refused, named, nothing saved",
      "has no pool 10.30.0.1 - 10.30.0.9" in loc and vars_now() == vt, loc)
st, loc, _ = web_post("/kea/reservations", {"mac": "02:00:00:00:00:44", "ip": "10.30.0.44", "hostname": "scope"},
                      adm, acsrf)
lab = {s["subnet"]: s for s in vars_key("dhcp")["subnets"]}.get("10.30.0.0/24", {})
# covers: web:post.kea.reservations agent:post.dhcp.reservations +
check("Kea tab: reserve an address -> saved in its subnet with the host name",
      "Reserved 10.30.0.44 for 02:00:00:00:00:44." in loc
      and any(r.get("ip") == "10.30.0.44" and r.get("hostname") == "scope" for r in lab.get("reservations", [])),
      (loc, lab))
vt = vars_now()
st, loc, _ = web_post("/kea/reservations", {"mac": "02:00:00:00:00:45", "ip": "10.99.0.5"}, adm, acsrf)
# covers: web:post.kea.reservations agent:post.dhcp.reservations -
check("Kea tab: a reservation outside every subnet is refused, said why, nothing saved",
      "10.99.0.5 is in none of the DHCP subnets" in loc and vars_now() == vt, loc)
st, loc, _ = web_post("/kea/options", {"option": "ntp-servers", "data": "10.30.0.1", "scope": "subnet",
                                       "target": "lab"}, adm, acsrf)
lab = {s["subnet"]: s for s in vars_key("dhcp")["subnets"]}.get("10.30.0.0/24", {})
# covers: web:post.kea.options agent:post.dhcp.options +
check("Kea tab: set an option on a subnet -> saved there",
      "Option ntp-servers set for" in loc and {"name": "ntp-servers", "data": "10.30.0.1"} in lab.get("options", []),
      (loc, lab))
vt = vars_now()
st, loc, _ = web_post("/kea/options", {"option": "ntp-servers", "data": "10.30.0.1", "scope": "subnet",
                                       "target": "nope"}, adm, acsrf)
# covers: web:post.kea.options agent:post.dhcp.options -
check("Kea tab: an option for a subnet that does not exist is refused, named, nothing saved",
      "no DHCP subnet 'nope'" in loc and vars_now() == vt, loc)
st, loc, _ = web_post("/kea/options/delete", {"option": "ntp-servers", "scope": "subnet", "target": "lab"}, adm, acsrf)
lab = {s["subnet"]: s for s in vars_key("dhcp")["subnets"]}.get("10.30.0.0/24", {})
# covers: web:post.kea.options.delete agent:post.dhcp.options.delete +
check("Kea tab: remove the option -> gone from the subnet", "Option ntp-servers removed from" in loc
      and not lab.get("options"), (loc, lab))
vt = vars_now()
st, loc, _ = web_post("/kea/options/delete", {"option": "ntp-servers", "scope": "subnet", "target": "lab"}, adm, acsrf)
# covers: web:post.kea.options.delete agent:post.dhcp.options.delete -
check("Kea tab: removing an option that is not set is refused, said so, nothing saved",
      "option ntp-servers is not set for" in loc and vars_now() == vt, loc)
st, loc, _ = web_post("/kea/classes", {"name": "pxe-uefi", "test": "option[93].hex == 0x0007",
                                       "next_server": "10.30.0.5", "boot_file": "ipxe.efi"}, adm, acsrf)
classes = {c["name"]: c for c in (vars_key("dhcp").get("client_classes") or [])}
# covers: web:post.kea.classes agent:post.dhcp.classes +
check("Kea tab: add a client class -> saved with its test, next server and boot file",
      "Client class pxe-uefi added." in loc and classes.get("pxe-uefi", {}).get("test") == "option[93].hex == 0x0007",
      (loc, classes))
vt = vars_now()
st, loc, _ = web_post("/kea/classes", {"name": "pxe-uefi", "test": "option[93].hex == 0x0009"}, adm, acsrf)
# covers: web:post.kea.classes agent:post.dhcp.classes -
check("Kea tab: a class that exists already is refused, named, nothing saved",
      "client class pxe-uefi exists" in loc and vars_now() == vt, loc)
st, loc, _ = web_post("/kea/classes/pxe-uefi/delete", {}, adm, acsrf)
# covers: web:post.kea.classes.*.delete agent:post.dhcp.classes.*.delete +
check("Kea tab: remove the client class -> gone", "Client class pxe-uefi removed." in loc
      and not vars_key("dhcp").get("client_classes"), loc)
vt = vars_now()
st, loc, _ = web_post("/kea/classes/ghost/delete", {}, adm, acsrf)
# covers: web:post.kea.classes.*.delete agent:post.dhcp.classes.*.delete -
check("Kea tab: removing a class that does not exist is refused, named, nothing saved",
      "no client class 'ghost'" in loc and vars_now() == vt, loc)
st, loc, _ = web_post("/kea/reservations/02:00:00:00:00:44/delete", {}, adm, acsrf)
lab = {s["subnet"]: s for s in vars_key("dhcp")["subnets"]}.get("10.30.0.0/24", {})
# covers: web:post.kea.reservations.*.delete agent:post.dhcp.reservations.*.delete +
check("Kea tab: remove the reservation -> gone", "Reservation for 02:00:00:00:00:44 removed." in loc
      and not lab.get("reservations"), (loc, lab))
vt = vars_now()
st, loc, _ = web_post("/kea/reservations/02:00:00:00:00:99/delete", {}, adm, acsrf)
# covers: web:post.kea.reservations.*.delete agent:post.dhcp.reservations.*.delete -
check("Kea tab: removing a reservation that does not exist is refused, named, nothing saved",
      "no reservation for 02:00:00:00:00:99" in loc and vars_now() == vt, loc)
vt = vars_now()
st, loc, _ = web_post("/kea/subnets/delete", {"subnet": "nope"}, adm, acsrf)
# covers: web:post.kea.subnets.delete agent:post.dhcp.subnets.delete -
check("Kea tab: removing a subnet that does not exist is refused, named, nothing saved",
      "no DHCP subnet 'nope'" in loc and vars_now() == vt, loc)
st, loc, _ = web_post("/kea/subnets/delete", {"subnet": "lab"}, adm, acsrf)
check("Kea tab: removing a subnet while Kea's leases cannot be read is refused without force, saying why",
      "active leases in 10.30.0.0/24 cannot be ruled out" in loc and vars_now() == vt, loc)
st, loc, _ = web_post("/kea/subnets/delete", {"subnet": "lab", "force": "on"}, adm, acsrf)
# covers: web:post.kea.subnets.delete agent:post.dhcp.subnets.delete +
check("Kea tab: remove the subnet with force (Kea is not running here) -> gone", "Subnet 10.30.0.0/24 removed." in loc
      and "10.30.0.0/24" not in vars_now(), loc)
vt = vars_now()
aud, aud_csrf = fresh(AUDITOR_ROLES)
for path in ("/kea/subnets", "/kea/subnets/update", "/kea/subnets/delete", "/kea/options", "/kea/options/delete",
             "/kea/classes", "/kea/classes/x/delete", "/kea/reservations", "/kea/reservations/x/delete"):
    st, _, body = web_post(path, {"network": "10.32.0.0/24", "name": "x", "subnet": "x", "option": "x", "data": "1",
                                  "test": "member('ALL')", "mac": "02:00:00:00:00:01", "ip": "10.32.0.1"}, aud, aud_csrf)
    # covers: web:post.kea.subnets web:post.kea.subnets.update web:post.kea.subnets.delete web:post.kea.options -
    # covers: web:post.kea.options.delete web:post.kea.classes web:post.kea.classes.*.delete web:post.kea.reservations -
    # covers: web:post.kea.reservations.*.delete -
    check(f"auditor: {path} is refused by fabric-agent (403, dhcp:write), nothing saved",
          st == 403 and "dhcp:write" in body and vars_now() == vt, (st, body[:200]))

# ---- the DNS filter tab (manual 1.12.2.14, 1.12.3.17): each change held for the tab's Apply, saved at Apply; a
# refusal says why when the change is held, and nothing waits or is saved


def filter_change(path, form):
    """A DNS filter change from the console: held for the tab's Apply (1.12.3.17), then that Apply, anything left
    discarded: (status, the hold's Location with its message, the Review after the Apply; "" when nothing was held)."""
    st, loc, _ = web_post(path, form, adm, acsrf)
    review = applied("dns-filter", adm) if "Waiting for Apply" in loc else ""
    req("POST", "/changes/dns-filter/discard", POSTH, {"csrf": acsrf}, cookie=adm)
    return st, loc, review


def site_lists():
    """The site's lists as vars.yaml has them now."""
    import yaml
    return (yaml.safe_load(vars_now()) or {}).get("dns_filter_lists") or []


vt = vars_now()
st, loc, _ = web_post("/dns-filter/lists", {"name": "Test list", "url": "https://lists.example.test/hosts.txt"},
                      adm, acsrf)
check("DNS filter: add a list -> held for Apply, back to its section, nothing saved yet",
      st == 303 and loc.startswith("/dns-filter?view=lists&msg=Waiting for Apply: Add the list Test list")
      and loc.endswith("#lists") and vars_now() == vt, loc)
review = applied("dns-filter", adm)
check("DNS filter: ...the tab's Apply saves it (fetched by the lists job once applied), the filter applied once",
      "https://lists.example.test/hosts.txt" in vars_now() and "Apply the DNS filter" in review
      and not newest_failed(review), review[-600:])
st, loc, review = filter_change("/dns-filter/lists/delete", {"url": "https://lists.example.test/hosts.txt"})
# covers: web:post.dns-filter.lists.delete agent:post.dns-filter.lists.delete +
check("DNS filter: remove the list -> held, gone at Apply", "Waiting for Apply: Remove the list" in loc
      and "lists.example.test" not in vars_now() and not newest_failed(review), loc)
vt = vars_now()
st, loc, review = filter_change("/dns-filter/lists/delete", {"url": "https://lists.example.test/other.txt"})
# covers: web:post.dns-filter.lists.delete agent:post.dns-filter.lists.delete -
check("DNS filter: removing a list that is not there is refused when held, named, nothing waits or is saved",
      "has no list with the url https://lists.example.test/other.txt" in loc and not review and vars_now() == vt, loc)
st, loc, review = filter_change("/dns-filter/lists", {"name": "x" * 201, "url": "https://lists.example.test/long.txt"})
# covers: web:post.dns-filter.lists -
check("DNS filter: a list name over 200 characters is refused when held, said why, nothing saved",
      "a list's name is at most 200 characters" in loc and not review and vars_now() == vt, loc)


def lists_form():
    """The lists form as the tab would show it now, every box unticked: the filter is off on this host, so the page
    has no lists section (its form is checked in tests/resolver/console.py and the dev preview); its rows and version
    come from the same reads fabric-agent makes (1.12.3.17)."""
    rows = filter_lists(yaml.safe_load(vars_now()) or {})["lists"]
    return {"shown": " ".join(r["id"] for r in rows), "version": lists_version(rows)}


# the lists form: every box at once, then the tab's Apply (1.12.3.17)
form = lists_form()
st, loc, _ = web_post("/dns-filter/lists", {"name": "Meanwhile", "url": "https://lists.example.test/m.txt"}, adm,
                      acsrf)
applied("dns-filter", adm)                     # the lists change after the page was shown
vt = vars_now()
st, loc, body = web_post("/dns-filter/lists/apply", form, adm, acsrf)
# covers: web:post.dns-filter.lists.apply agent:post.pending.hold -
check("DNS filter: Apply changes from a page whose lists changed since is refused, saying why, nothing saved",
      st == 200 and "changed since this page was shown" in body and vars_now() == vt, (st, loc, body[:300]))
form = lists_form()
st, loc, _ = web_post("/dns-filter/lists/apply", form, adm, acsrf)
review = applied("dns-filter", adm) if "Applying" in loc else ""
# covers: web:post.dns-filter.lists.apply +
check("DNS filter: Apply changes with every box unticked unticks every list in one change, kept on the site",
      st == 303 and "Applying 1 change" in loc and loc.endswith("#lists") and site_lists()
      and not any(i.get("enabled", True) for i in site_lists())
      and "https://lists.example.test/m.txt" in [i.get("url") for i in site_lists()]
      and not newest_failed(review), (loc, review[-400:]))
st, loc, review = filter_change("/dns-filter/lists/delete", {"url": "https://lists.example.test/m.txt"})

st, loc, review = filter_change("/dns-filter/rules", {"kind": "block", "name": "ads.example.test"})
check("DNS filter: block a name -> held, saved at Apply", "Waiting for Apply: Block ads.example.test" in loc
      and "ads.example.test" in vars_now() and not newest_failed(review), loc)
vt = vars_now()
for form, why in (({"kind": "maybe", "name": "x.example.test"}, "kind: allow or block"),
                  ({"kind": "block", "name": "bad name!"}, "is not a DNS name"),
                  ({"kind": "block", "name": "pi-core.lan.test"}, "inside fabric's own domains")):
    st, loc, review = filter_change("/dns-filter/rules", form)
    # covers: web:post.dns-filter.rules agent:post.dns-filter.rules -
    check(f"DNS filter: a rule refused when held ({why}): said why, nothing saved", why in loc and not review
          and vars_now() == vt, loc)
st, loc, review = filter_change("/dns-filter/rules/delete", {"kind": "block", "name": "ads.example.test"})
# covers: web:post.dns-filter.rules.delete agent:post.dns-filter.rules.delete +
check("DNS filter: lift the block -> gone at Apply", "Waiting for Apply" in loc
      and "ads.example.test" not in vars_now() and not newest_failed(review), loc)
vt = vars_now()
st, loc, review = filter_change("/dns-filter/rules/delete", {"kind": "block", "name": "ads.example.test"})
# covers: web:post.dns-filter.rules.delete agent:post.dns-filter.rules.delete -
check("DNS filter: lifting a block that is not there is refused when held, named, nothing saved",
      "ads.example.test is not blocked by a rule of" in loc and not review and vars_now() == vt, loc)
st, loc, review = filter_change("/dns-filter/upstreams", {"upstreams": "9.9.9.9 dns.quad9.net"})
# covers: web:post.dns-filter.upstreams agent:post.dns-filter.upstreams +
check("DNS filter: set the upstreams -> held, saved at Apply with the name on each certificate",
      "Waiting for Apply: Set the upstreams to 9.9.9.9, dns.quad9.net" in loc and loc.endswith("#upstreams")
      and "dns.quad9.net" in vars_now() and not newest_failed(review), loc)
vt = vars_now()
st, loc, review = filter_change("/dns-filter/upstreams", {"upstreams": "9.9.9.9"})
# covers: web:post.dns-filter.upstreams agent:post.dns-filter.upstreams -
check("DNS filter: an upstream without its certificate name is refused when held, said why, nothing saved",
      "an address and the name on its certificate" in loc and not review and vars_now() == vt, loc)
vt = vars_now()
out = agent_call("POST", "/v1/dns-filter/safe-search", "alice", ADMIN_ROLES, {"group": "kids", "on": "on",
                                                                              "youtube": "loose"})
# covers: agent:post.dns-filter.safe-search -
check("refused: a YouTube level that is not one (400, said why), nothing saved",
      " 400 " in out and "youtube: strict or moderate" in out and vars_now() == vt, out)
out = agent_call("POST", "/v1/dns-filter/groups/delete", "alice", ADMIN_ROLES, {"name": "kids"})
# covers: agent:post.dns-filter.groups.delete -
check("refused: removing a client group that does not exist (400, named), nothing saved",
      " 400 " in out and "no client group is called kids" in out and vars_now() == vt, out)
# the console's own forms for groups and safe search (they answered 500 before 0.9: the web's list of changes lacked
# them, 2.3.1.16)
st, loc, review = filter_change("/dns-filter/groups", {"name": "kids", "clients": "192.168.7.64/27"})
# covers: web:post.dns-filter.groups agent:post.dns-filter.groups +
check("DNS filter: a client group made from the console -> held, back to its card, saved at Apply",
      "Waiting for Apply: Set client group kids: 192.168.7.64/27" in loc and loc.endswith("#group-kids")
      and "kids" in vars_now() and not newest_failed(review), (st, loc))
vt = vars_now()
st, loc, review = filter_change("/dns-filter/groups", {"name": "kids2", "clients": "not-an-address"})
# covers: web:post.dns-filter.groups agent:post.dns-filter.groups -
check("DNS filter: a group whose client is not an address is refused when held, said why, nothing saved",
      "is not an address or a subnet" in loc and not review and vars_now() == vt, (st, loc))
st, loc, review = filter_change("/dns-filter/safe-search", {"group": "kids", "on": "on", "youtube": "moderate",
                                                            "back": "groups"})
# covers: web:post.dns-filter.safe-search agent:post.dns-filter.safe-search +
check("DNS filter: strict safe search on for the group, from the console -> held, saved at Apply",
      "Waiting for Apply: Strict safe search on for kids" in loc and vars_now() != vt and not newest_failed(review),
      (st, loc))
vt = vars_now()
st, loc, review = filter_change("/dns-filter/safe-search", {"group": "kids", "on": "on", "youtube": "loose"})
# covers: web:post.dns-filter.safe-search -
check("DNS filter: a YouTube level that is not one is refused when held, said why, nothing saved",
      "youtube: strict or moderate" in loc and not review and vars_now() == vt, (st, loc))
st, loc, review = filter_change("/dns-filter/groups/delete", {"name": "kids"})
# covers: web:post.dns-filter.groups.delete agent:post.dns-filter.groups.delete +
check("DNS filter: the group removed from the console -> held, gone at Apply, its clients answered as everyone",
      "Waiting for Apply: Remove client group kids" in loc and "kids" not in vars_now() and not newest_failed(review),
      (st, loc))
vt = vars_now()
st, loc, review = filter_change("/dns-filter/groups/delete", {"name": "kids"})
# covers: web:post.dns-filter.groups.delete -
check("DNS filter: removing a group that is not there, from the console, is refused when held, nothing saved",
      "no client group is called kids" in loc and not review and vars_now() == vt, (st, loc))
st, loc, _ = web_post("/dns-filter/fetch", {}, adm, acsrf)
# covers: web:post.dns-filter.fetch agent:post.dns-filter.fetch -
check("DNS filter: Fetch now (done at once, never held) when the lists job cannot start is refused, saying so",
      "the lists job could not start" in loc and vars_now() == vt, loc)
out = agent_call("POST", "/v1/dns-filter/querylog", "alice", ADMIN_ROLES, {"name": "bad name!"})
# covers: agent:post.dns-filter.querylog -
check("refused: a query-log search for something that is not a DNS name (400, said why)",
      " 400 " in out and "is not a DNS name" in out, out)
aud, aud_csrf = fresh(AUDITOR_ROLES)
for path in ("/dns-filter/lists", "/dns-filter/lists/delete", "/dns-filter/rules", "/dns-filter/rules/delete",
             "/dns-filter/upstreams", "/dns-filter/lists/apply"):
    st, loc, body = web_post(path, {"name": "x.example.test", "url": "https://x.example.test/l", "kind": "block",
                                    "upstreams": "none", "clients": "192.168.7.81", "shown": "", "version": ""},
                             aud, aud_csrf)
    # covers: web:post.dns-filter.lists web:post.dns-filter.lists.delete web:post.dns-filter.rules -
    # covers: web:post.dns-filter.rules.delete web:post.dns-filter.upstreams web:post.dns-filter.lists.apply -
    check(f"auditor: {path} is refused (nothing held without dns:filter), nothing saved",
          st in (200, 303, 403) and vars_now() == vt
          and not agent_call("GET", "/v1/pending", "audrey", AUDITOR_ROLES).count('"dns-filter"'), (st, loc, body[:200]))
st, _, body = web_post("/dns-filter/fetch", {}, aud, aud_csrf)
# covers: web:post.dns-filter.fetch -
check("auditor: /dns-filter/fetch is refused by fabric-agent (403, dns:filter)", st == 403 and "dns:filter" in body,
      (st, body[:200]))
out = agent_call("POST", "/v1/pending/hold", "audrey", AUDITOR_ROLES,
                 {"route": "dns-filter/rules", "body": {"kind": "block", "name": "x.example.test"}})
check("auditor: fabric-agent refuses to hold a DNS filter change without dns:filter (400, the permission named)",
      " 400 " in out and "you need the permission dns:filter" in out and vars_now() == vt, out)

# ---- the FreeRADIUS tab (manual 1.11): refused while 802.1X is off; with it on, each change saved
vt, st_before = vars_now(), secrets_now()
st, loc, _ = web_post("/freeradius/clients", {"name": "switch1", "address": "192.168.7.20"}, adm, acsrf)
# covers: web:post.freeradius.clients -
check("802.1X off: adding a client is refused at once, saying 802.1X is off, nothing saved",
      st == 303 and "802.1X is off (install_freeradius: false)" in loc and vars_now() == vt
      and secrets_now() == st_before, loc)
web_post("/freeradius/people", {"group": "site-lan", "vlan": "20"}, adm, acsrf)
page = applied("radius", adm)
# covers: web:post.freeradius.people -
check("802.1X off: mapping a group is refused at Apply, saying 802.1X is off, nothing saved",
      "802.1X is off (install_freeradius: false)" in page and vars_now() == vt and secrets_now() == st_before,
      page[-1500:])
web_post("/changes/radius/discard", {}, adm, acsrf)
open(VARS, "a").write("install_freeradius: true\n")
st, _, body = web_post("/freeradius/clients", {"name": "switch1", "address": "192.168.7.20",
                                               "message_authenticator": "1"}, adm, acsrf)
secret1 = body.split('<pre class="secret">')[1].split("<")[0] if '<pre class="secret">' in body else ""
# covers: web:post.freeradius.clients agent:post.radius.clients +
check("802.1X on: add a RADIUS client -> its shared secret shown once, kept in the secrets, never in vars.yaml",
      st == 200 and secret1 and "switch1" in vars_now() and secret1 not in vars_now() and secret1 in secrets_now(),
      (st, body[:300]))
vt, st_before = vars_now(), secrets_now()
st, loc, _ = web_post("/freeradius/clients", {"name": "switch2", "address": "999.1.1.1"}, adm, acsrf)
# covers: web:post.freeradius.clients -
check("802.1X: a client whose address is not one is refused, said why, nothing saved",
      st == 303 and "switch2: address must be an IP address" in loc and vars_now() == vt and secrets_now() == st_before, loc)
st, _, body = web_post("/freeradius/clients/switch1/rotate", {}, adm, acsrf)
secret2 = body.split('<pre class="secret">')[1].split("<")[0] if '<pre class="secret">' in body else ""
# covers: web:post.freeradius.clients.*.rotate agent:post.radius.clients.*.rotate +
check("802.1X: a new shared secret for the client -> shown once, the old one replaced in the secrets",
      st == 200 and secret2 and secret2 != secret1 and secret2 in secrets_now() and secret1 not in secrets_now(),
      (st, body[:300]))
vt, st_before = vars_now(), secrets_now()
st, loc, _ = web_post("/freeradius/clients/ghost/rotate", {}, adm, acsrf)
# covers: web:post.freeradius.clients.*.rotate agent:post.radius.clients.*.rotate -
check("802.1X: a new secret for a client that does not exist is refused at once, named, nothing changed",
      st == 303 and "no RADIUS client ghost" in loc and vars_now() == vt and secrets_now() == st_before, loc)
web_post("/freeradius/clients/ghost/delete", {}, adm, acsrf)
page = applied("radius", adm)
# covers: web:post.freeradius.clients.*.delete agent:post.radius.clients.*.delete -
check("802.1X: removing a client that does not exist is refused at Apply, named, nothing changed",
      "no RADIUS client ghost" in page and vars_now() == vt and secrets_now() == st_before, page[-1500:])
web_post("/changes/radius/discard", {}, adm, acsrf)


st, loc, _ = web_post("/freeradius/people", {"group": "site-lan", "vlan": "20"}, adm, acsrf)
check("802.1X: mapping a group is held on RADIUS clients (1.8.6.5), nothing saved yet",
      "Let members of site-lan" in loc and not vars_key("radius_people"), loc)
applied("radius", adm)
people = {p["group"]: p for p in (vars_key("radius_people") or [])}
# covers: web:post.freeradius.people agent:post.radius.people +
check("802.1X: ...applied: members of the group may join by password, on their VLAN",
      str(people.get("site-lan", {}).get("vlan")) == "20", people)
vt = vars_now()
web_post("/freeradius/people", {"group": "lan-admins", "vlan": "5000"}, adm, acsrf)
page = applied("radius", adm)
# covers: web:post.freeradius.people -
check("802.1X: a VLAN outside 1-4094 is refused at Apply, said why, nothing saved",
      "lan-admins: VLAN must be 1-4094" in page and vars_now() == vt, page[-1500:])
web_post("/changes/radius/discard", {}, adm, acsrf)
web_post("/freeradius/people/site-lan/delete", {}, adm, acsrf)
applied("radius", adm)
# covers: web:post.freeradius.people.*.delete agent:post.radius.people.*.delete +
check("802.1X: unmap the group, applied -> its members may no longer join by password",
      not vars_key("radius_people"), vars_key("radius_people"))
vt = vars_now()
web_post("/freeradius/people/site-lan/delete", {}, adm, acsrf)
page = applied("radius", adm)
# covers: web:post.freeradius.people.*.delete agent:post.radius.people.*.delete -
check("802.1X: unmapping a group that is not mapped is refused at Apply, named, nothing saved",
      "group site-lan is not mapped for 802.1X" in page and vars_now() == vt, page[-1500:])
web_post("/changes/radius/discard", {}, adm, acsrf)
web_post("/freeradius/clients/switch1/delete", {}, adm, acsrf)
applied("radius", adm)
# covers: web:post.freeradius.clients.*.delete agent:post.radius.clients.*.delete +
check("802.1X: remove the client, applied -> gone from vars.yaml and its secret from the secrets",
      "switch1" not in vars_now() and secret2 not in secrets_now(), vars_now()[-300:])
vt, st_before = vars_now(), secrets_now()
aud, aud_csrf = fresh(AUDITOR_ROLES)
for path in ("/freeradius/clients", "/freeradius/clients/switch1/rotate", "/freeradius/clients/switch1/delete",
             "/freeradius/people", "/freeradius/people/site-lan/delete"):
    st, loc, body = web_post(path, {"name": "evil", "address": "192.168.7.66", "group": "site-lan"}, aud, aud_csrf)
    # covers: web:post.freeradius.clients web:post.freeradius.clients.*.rotate web:post.freeradius.clients.*.delete -
    # covers: web:post.freeradius.people web:post.freeradius.people.*.delete -
    check(f"auditor: {path} is refused by fabric-agent (403 at once, or when held), radius:admin named, nothing "
          "changed", ((st == 403 and "radius:admin" in body) or (st == 303 and "radius:admin" in loc))
          and vars_now() == vt and secrets_now() == st_before, (st, loc, body[:200]))
text = vars_now().replace("install_freeradius: true\n", "")
open(VARS, "w").write(text)

# ---- the vault's unlock methods: this host has no vault key; a method that does not exist is refused by name
adm, acsrf = fresh()
for action in ("test", "remove"):
    st, loc, _ = web_post(f"/openbao/slots/ghost/{action}", {"confirm": "pi-core"}, adm, acsrf)
    # covers: web:post.openbao.slots.*.test web:post.openbao.slots.*.remove -
    # covers: agent:post.vault.slots.*.test agent:post.vault.slots.*.remove -
    check(f"vault: {action} an unlock method that does not exist -> refused, said why",
          st == 303 and "no unlock method 'ghost'" in loc, loc)

# ---- an image update or rollback from the Overview: refused without images:update; a service fabric does not run
# is refused by the job, saying so
aud, aud_csrf = fresh(AUDITOR_ROLES)
for action in ("update", "rollback"):
    st, _, body = web_post(f"/overview/images/nginx/{action}", {}, aud, aud_csrf)
    # covers: web:post.overview.images.*.update web:post.overview.images.*.rollback -
    check(f"auditor: an image {action} from the Overview is refused by fabric-agent (403, images:update)",
          st == 403 and "images:update" in body, (st, body[:200]))
print("--- the setup wizard (manual 1.8.5): a plan and its apply through the real agent, the settings file")
wsess, wcsrf = fresh()
before = vars_now()
st, _, body = web_post("/settings/step", {"go": "signin", "install_fluentbit": "true"}, wsess, wcsrf)
# covers: web:post.settings.step +
check("wizard: Next to Passwords and sign-in keeps what was typed (log forwarding on); the policy and Kerberos "
      "left to their pages, linked (2.1.8.19)", st == 200 and 'name="policy_minimum_length"' not in body
      and 'href="/directory/kerberos"' in body and 'type="hidden" name="install_fluentbit" value="true"' in body,
      (st, body[:400]))
st, _, body = web_post("/settings/plan", {"install_fluentbit": "true", "log_target": "logs.lan.test:514"},
                        wsess, wcsrf)    # log forwarding needs somewhere to send the logs
# covers: web:post.settings.plan agent:post.settings.plan +
check("wizard: the plan through the real agent: install_fluentbit off -> on, Apply, nothing changed yet",
      st == 200 and "<code>install_fluentbit</code>" in body and "<code>on</code>" in body
      and 'action="/settings/apply"' in body and vars_now() == before, (st, body[:600]))
plan_id = body.split('name="plan" value="')[1].split('"')[0]
st, _, body = web_post("/settings/plan", {"host_ram_capacity": "2"}, wsess, wcsrf)
# covers: web:post.settings.plan agent:post.settings.plan -
check("wizard: an invalid value refused by the agent, named, back on Review, nothing changed",
      st == 200 and "Refused, nothing changed: host_ram_capacity" in body and vars_now() == before, (st, body[:600]))
(st, hd, sc, _), _, _ = login(tamper="stale")
old_sess = cookie_val(sc, "__Host-webui")
st, loc, _ = web_post("/settings/apply", {"plan": plan_id}, old_sess, cookie_csrf(old_sess))
# covers: web:post.settings.apply -
check("wizard: Apply with a sign-in older than 5 minutes -> sent to sign in again, nothing changed",
      st == 303 and loc.startswith("/login?next=/settings") and vars_now() == before, (st, loc))
out = agent_call("POST", "/v1/settings/apply", "bob", ADMIN_ROLES, {"plan": plan_id})
# covers: agent:post.settings.apply -
check("agent: another person's plan refused (no such plan)", " 400 " in out and "no such plan" in out, out)
st, loc, _ = web_post("/settings/apply", {"plan": plan_id}, wsess, wcsrf)
# covers: web:post.settings.apply agent:post.settings.apply +
check("wizard: Apply -> the apply job's page", st == 303 and loc.startswith("/jobs/"), (st, loc))
job_page = ""
for _ in range(600):        # until the job has ended: its page says how (a page not yet there, or Running, is not it)
    st, _, _, job_page = req("GET", loc, ALICE, cookie=wsess)
    if st == 200 and ("flash bad" in job_page or "flash ok" in job_page):
        break
    time.sleep(0.2)
audit_now = open(f"{W}/fabric/archive/audit.log").read()
check("wizard: the change saved and audited SETTINGS_CHANGE from web with the key; this test install's apply "
      "fails (nothing deployed here), and the job says so",
      vars_key("install_fluentbit") is True and "SETTINGS_CHANGE" in audit_now
      and "from web: install_fluentbit" in audit_now and "did not finish" in job_page,
      (vars_key("install_fluentbit"), job_page[-600:]))
st, loc, _ = web_post("/settings/apply", {"plan": plan_id}, wsess, wcsrf)
check("wizard: a plan is applied once (no such plan after)", st == 303 and "no such plan" in loc, loc)
# covers: web:get.settings.export agent:get.settings.export +
st, hd, _, text = req("GET", "/settings/export", ALICE, cookie=wsess)
check("export: a YAML download with every wizard setting, no console-only setting, no secret",
      st == 200 and hd.get("Content-Type", "").startswith("text/yaml") and "fabric_settings: 1" in text
      and "install_fluentbit: true" in text and "signin_kerberos: false" in text and "host_ip" not in text
      and "attachment" in hd.get("Content-Disposition", ""),
      (st, text[:400]))
changed = text.replace("install_fluentbit: true", "install_fluentbit: false").replace(
    "signin_kerberos: false", "signin_kerberos: true") + "  webui_oidc_secret: x\n  host_ip: 10.0.0.9\n"
# covers: web:post.settings.import +
st, hd, body = req_upload("/settings/import", POSTH, {"csrf": wcsrf}, {"file": ("site.yaml", changed.encode())}, wsess)
check("import: the file's plan (log forwarding on -> off; Kerberos sign-in off -> on: the file still sets what the "
      "form leaves to its page, 2.1.8.19), the secret and the network ignored with why, nothing changed",
      st == 200 and "<code>install_fluentbit</code>" in body and "<code>signin_kerberos</code>" in body
      and "from a settings file" in body and "webui_oidc_secret" in body and "a secret" in body
      and "console only" in body and vars_key("install_fluentbit") is True, (st, body[:800]))
# covers: web:post.settings.import -
st, hd, body = req_upload("/settings/import", POSTH, {"csrf": wcsrf},
                          {"file": ("bad.yaml", changed.replace("fabric_settings: 1", "fabric_settings: 2").encode())},
                          wsess)
check("import refused: another format, said why, nothing changed",
      st == 303 and "fabric_settings" in urllib.parse.unquote_plus(hd.get("Location", ""))
      and vars_key("install_fluentbit") is True, (st, hd.get("Location")))
st, hd, body = req_upload("/settings/import", POSTH, {"csrf": wcsrf}, {"file": ("bad.yaml", changed.replace(
    "fabric_settings: 1", "fabric_settings: 1").replace("signin_kerberos: true", "signin_kerberos: maybe").encode())},
    wsess)
check("import refused: one invalid wizard value refuses the whole file, named",
      st == 303 and "signin_kerberos" in urllib.parse.unquote_plus(hd.get("Location", "")), (st, hd.get("Location")))
# covers: agent:get.settings agent:get.settings.export agent:post.settings.plan agent:post.settings.dismiss -
for method, route in (("GET", "/v1/settings"), ("GET", "/v1/settings/export"), ("POST", "/v1/settings/plan"),
                      ("POST", "/v1/settings/apply"), ("POST", "/v1/settings/dismiss")):
    out = agent_call(method, route, "carol", AUDITOR_ROLES, {"form": {"signin_kerberos": "false"}})
    check(f"auditor token: {method} {route} refused (403, settings:admin)", " 403 " in out and "settings:admin" in out,
          out)
# covers: web:get.settings web:get.settings.export -
for path in ("/settings", "/settings/export"):
    st, _, _, body = req("GET", path, ALICE, cookie=aud)
    check(f"auditor: {path} refused (403, settings:admin), no Settings tab elsewhere",
          st == 403 and "settings:admin" in body, (st, body[:200]))
check("auditor: no Settings tab", 'href="/settings"' not in req("GET", "/", ALICE, cookie=aud)[3])
st, _, body = web_post("/settings/plan", {"signin_kerberos": "false"}, aud, aud_csrf)
check("auditor: a crafted plan post refused by the agent (403)", st == 403 and "settings:admin" in body, (st, body[:200]))
# ---------------------------------------------- without a client certificate (webui_client_cert off, manual 2.3.6.2.6.3)
json.dump({**cfg, "client_cert": False}, open(f"{W}/config/webui.json", "w"))
os.remove(f"{W}/run/web.sock")
sh(f"docker restart {CWEBUI} >/dev/null")
for _ in range(100):
    if os.path.exists(f"{W}/run/web.sock"):
        break
    time.sleep(0.2)
st, hd, *_ = req("GET", "/")
check("certificate off: no certificate, no session -> redirect to /login (not 403)",
      st == 303 and hd.get("Location") == "/login", (st, hd))
(st, hd, sc, _), _, _ = login(cert={}, user="dave")
sess = cookie_val(sc, "__Host-webui")
check("certificate off: a Keycloak sign-in alone makes the session (no CN to match)", st == 200 and sess, (st, sc))
st, _, _, body = req("GET", "/", cookie=sess)
check("certificate off: the session cookie opens the console", st == 200 and "dave" in body, st)
st, hd, *_ = req("GET", "/")
check("certificate off: still no way in without a session", st == 303, st)
(st, hd, sc, _), _, _ = login(cert={}, user="erin", roles=())
st2, hd2, *_ = req("GET", "/", cookie=cookie_val(sc, "__Host-webui"))
check("certificate off: a person without a fabric role signs in to My account alone (2.1.8.11)",
      st == 200 and st2 == 303 and hd2.get("Location") == "/account", (st, st2, hd2.get("Location")))
audit_tail = open(f"{W}/fabric/archive/audit.log").read() if os.path.exists(f"{W}/fabric/archive/audit.log") else ""
check("certificate off: the sign-in is audited as made without a certificate",
      "dave" in audit_tail and "no client certificate" in audit_tail, audit_tail[-300:])
# the Security page (manual 2.3.6.2.6.4): admins only; turning the certificate on needs this browser's own certificate
csrf = req("GET", "/", cookie=sess)[3].split('name="csrf" value="')[1].split('"')[0]
st, _, _, page = req("GET", "/settings/sign-in", cookie=sess)
# covers: web:get.settings.sign-in +
check("Security page: the admin sees each layer and its raises", st == 200 and "admin-2fa" in page
      and 'action="/security/raise"' in page, (st, page[:300]))
st, hd, *_ = req("POST", "/security/raise", {"Origin": "https://mgr.test"},
                 {"csrf": csrf, "layer": "client-cert", "value": "on"}, cookie=sess)
# covers: web:post.security.raise -
check("refused: turning the client certificate on while this browser presents none (never locks the admin out)",
      st == 303 and "did+not+present" in hd.get("Location", "").replace("%20", "+"), (st, hd.get("Location")))
out = agent_call("GET", "/v1/security", "carol", AUDITOR_ROLES)
# covers: agent:get.security -
check("auditor token: may not read or raise sign-in security (403, security:raise)",
      " 403 " in out and "security:raise" in out, out)
out = agent_call("GET", "/v1/security", "alice", ADMIN_ROLES)
check("admin token: may read the layers", " 200 " in out, out)
out = agent_call("POST", "/v1/security/raise", "alice", ADMIN_ROLES, {"layer": "admin-2fa", "value": "sms"})
# covers: agent:post.security.raise -
check("refused through the agent: a value that is no level (400)", " 400 " in out, out)
testrun.remove("container", CWEBUI)                     # this run's only
testrun.remove("network", CWNET)
subprocess.run(["docker", "rmi", IMAGE], capture_output=True)
agent.terminate()
kc.shutdown()
failed = [n for n, ok in results if not ok]
print(f"\n{len(results) - len(failed)}/{len(results)} passed")
if failed:
    AGENT_LOG.close()
    print(open(f"{W}/agent.log").read()[-3000:])
    print(subprocess.run(['docker', 'logs', CWEBUI], capture_output=True, text=True).stdout[-2000:])
sys.exit(1 if failed else 0)
