"""Spike Q22 (manual 2.3.6.34): a carried person's Kerberos keys made at their first sign-in, by a sign-in step of
fabric's own in Keycloak. Run as root on the sandbox's rebuilt install (tests/sandbox/rebuild.sh with KEEP=1), after
build.sh made the image fabric/keycloak:rekey:
    python3 q22.py before     can the carried person get a Kerberos ticket with the password she knows?
    python3 q22.py swap       Keycloak run from the image with the step; the flow's password step replaced by it
    python3 q22.py mark       the person marked in the directory, the mark read by Keycloak (a mapper)
    python3 q22.py signin     she signs in at Keycloak's own form, as a browser does (add `wrong` for a wrong password)
    python3 q22.py after      a ticket now? the mark? when the password was last set?
It prints findings only, never a secret. The mark here is the directory's `comment` attribute, standing in for an
attribute of fabric's schema. It changes the install: a sandbox only."""
import html
import json
import re
import subprocess
import sys
import time
import urllib.parse

sys.path[0:0] = ["/opt/fabric/lib", "/opt/fabric/lib/webui"]
from fabriclib.common.load_vars import load_vars  # noqa: E402
from fabriclib.keycloak.keycloak_admin import keycloak_admin  # noqa: E402
from fabriclib.secrets.load_secrets import load_secrets  # noqa: E402
from webui.tlsclient import PinnedHTTPSConnection  # noqa: E402

PERSON, CLIENT, REDIRECT = "alice", "rebuild-app", "https://app.example/cb"
STEP, OLD_STEP, MARK = "fabric-username-password-form", "auth-username-password-form", "fabric_rekey_pending"
COMPOSE = "/opt/keycloak/docker-compose.yml"
SAMDB = "import json, sys; sys.path.insert(0, '/fabric'); G = json.load(sys.stdin)\n" \
        "from open_samdb import open_samdb; samdb, lp = open_samdb('/data/etc/smb.conf')\nimport ldb\n"


def say(what, value):
    print(f"{what}: {value}", flush=True)


def secret(path):
    with open(path) as f:
        return f.read().strip()


def in_dc(code, given):
    res = subprocess.run(["docker", "exec", "-i", "samba", "python3", "-c", SAMDB + code], input=json.dumps(given),
                         capture_output=True, text=True)
    return (res.stdout.strip().splitlines() or [res.stderr.strip()[-300:]])[-1]


def person_state():
    return in_dc("r = samdb.search(base=str(samdb.domain_dn()), scope=ldb.SCOPE_SUBTREE, "
                 "expression='(sAMAccountName=%s)' % G['name'], attrs=['pwdLastSet', 'comment', 'badPwdCount'])\n"
                 "print(json.dumps({a: str(r[0][a][0]) if a in r[0] else None for a in "
                 "('pwdLastSet', 'comment', 'badPwdCount')}))", {"name": PERSON})


def ticket(v):
    """kinit in the DC's container, the password on stdin; True when a ticket is given."""
    realm = v["ad_domain"].upper()
    res = subprocess.run(["docker", "exec", "-i", "-e", "KRB5CCNAME=/tmp/q22cc", "samba", "kinit", f"{PERSON}@{realm}"],
                         input=secret("/root/person-pw") + "\n", capture_output=True, text=True)
    return res.returncode == 0, (res.stderr.strip().splitlines() or [""])[-1][:160]


def before(v, s):
    say("a Kerberos ticket with the password she knows", ticket(v))
    say("the person in the directory", person_state())


def swap(v, s):
    text = open(COMPOSE).read()
    new = re.sub(r"(\n\s+image: )\S+", r"\1fabric/keycloak:rekey", text, count=1)
    if new != text:
        open(COMPOSE, "w").write(new)
    res = subprocess.run(["docker", "compose", "-f", COMPOSE, "up", "-d"], capture_output=True, text=True)
    say("Keycloak run from the image with the step", f"exit {res.returncode} {res.stderr.strip()[-200:]}")
    kc, realm = keycloak_admin(v, s)
    started = time.time()
    while time.time() - started < 240:
        try:
            kc.call("GET", f"/{realm}")
            break
        except (SystemExit, OSError, Exception) as exc:      # noqa: BLE001 — a spike: wait for Keycloak to answer
            last = str(exc)[:120]
            time.sleep(5)
    else:
        return say("Keycloak did not answer", last)
    say("Keycloak answers after", f"{time.time() - started:.0f} s")
    known = kc.call("GET", f"/{realm}/authentication/authenticator-providers")[1]
    say("the step is a provider Keycloak knows", [p.get("displayName") for p in known if p.get("id") == STEP])
    base = f"/{realm}/authentication"
    for alias in ("fabric-signin", "fabric-admin-signin"):
        execs = kc.call("GET", f"{base}/flows/{alias}/executions")[1]
        old = [e for e in execs if e.get("providerId") == OLD_STEP]
        if not old:
            say(f"{alias}", "no password step of Keycloak's own (swapped already?)")
            continue
        kc.call("DELETE", f"{base}/executions/{old[0]['id']}")
        kc.call("POST", f"{base}/flows/{urllib.parse.quote(alias + ' first factor')}/executions/execution",
                {"provider": STEP})
        execs = kc.call("GET", f"{base}/flows/{alias}/executions")[1]
        new = [e for e in execs if e.get("providerId") == STEP][0]
        kc.call("PUT", f"{base}/flows/{alias}/executions", dict(new, requirement=old[0]["requirement"]))
        execs = kc.call("GET", f"{base}/flows/{alias}/executions")[1]
        say(f"{alias} now", [(e.get("level"), e.get("providerId") or e.get("displayName"), e.get("requirement"))
                             for e in execs])


def mark(v, s):
    kc, realm = keycloak_admin(v, s)
    realm_id = kc.call("GET", f"/{realm}")[1]["id"]
    links = kc.call("GET", f"/{realm}/components?type=org.keycloak.storage.UserStorageProvider")[1]
    link = links[0]
    say("the directory link", {k: link["config"].get(k) for k in ("editMode", "vendor", "importEnabled", "bindDn")})
    mappers = kc.call("GET", f"/{realm}/components?parent={link['id']}")[1]
    if not any(m["name"] == "fabric rekey" for m in mappers):
        kc.call("POST", f"/{realm}/components",
                {"name": "fabric rekey", "providerId": "user-attribute-ldap-mapper", "parentId": link["id"],
                 "providerType": "org.keycloak.storage.ldap.mappers.LDAPStorageMapper",
                 "config": {"ldap.attribute": ["comment"], "user.model.attribute": [MARK], "read.only": ["false"],
                            "always.read.value.from.ldap": ["true"], "is.mandatory.in.ldap": ["false"]}})
    say("the mark's mapper", "made" if realm_id else "")
    say("the person marked in the directory", in_dc(
        "r = samdb.search(base=str(samdb.domain_dn()), scope=ldb.SCOPE_SUBTREE, "
        "expression='(sAMAccountName=%s)' % G['name'], attrs=[])\n"
        "m = ldb.Message(); m.dn = r[0].dn\n"
        "m['comment'] = ldb.MessageElement('pending', ldb.FLAG_MOD_REPLACE, 'comment')\n"
        "samdb.modify(m); print('marked')", {"name": PERSON}))
    users = kc.call("GET", f"/{realm}/users?username={PERSON}&exact=true")[1]
    say("Keycloak reads the mark", [(u["username"], (u.get("attributes") or {}).get(MARK)) for u in users])


class Browser:
    """Requests to Keycloak's own port as a browser makes them: cookies kept, redirects not followed."""

    def __init__(self, v):
        self.v, self.cookies = v, {}
        self.ca = f"{v['deploy_base_dir']}/stepca/data/certs/root_ca.crt"

    def request(self, method, url, form=None):
        parts = urllib.parse.urlsplit(url)
        conn = PinnedHTTPSConnection(self.v["ip_keycloak"], 8443, self.v["hostname_keycloak"], self.ca)
        headers = {"Host": self.v["hostname_keycloak"], "X-Forwarded-Proto": "https",
                   "X-Forwarded-Host": self.v["hostname_keycloak"],
                   "Cookie": "; ".join(f"{k}={val}" for k, val in self.cookies.items())}
        body = None
        if form is not None:
            body = urllib.parse.urlencode(form)
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        conn.request(method, parts.path + ("?" + parts.query if parts.query else ""), body=body, headers=headers)
        res = conn.getresponse()
        for value in res.msg.get_all("Set-Cookie") or []:
            name, _, rest = value.partition("=")
            self.cookies[name] = rest.split(";")[0]
        return res.status, res.getheader("Location") or "", res.read().decode(errors="replace")


def signin(v, s, wrong=False):
    realm = v.get("webui_realm") or v["domain"]
    b = Browser(v)
    query = urllib.parse.urlencode({"client_id": CLIENT, "redirect_uri": REDIRECT, "response_type": "code",
                                    "scope": "openid"})
    status, loc, page = b.request("GET", f"/realms/{realm}/protocol/openid-connect/auth?{query}")
    action = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', page)
    say("Keycloak's sign-in form", (status, bool(action)))
    if not action:
        return say("the page", re.sub(r"\s+", " ", page)[:300])
    password = "not-her-password" if wrong else secret("/root/person-pw")
    started = time.time()
    status, loc, page = b.request("POST", html.unescape(action.group(1)),
                                  {"username": PERSON, "password": password, "credentialId": ""})
    title = re.search(r"<title>([^<]*)</title>", page)
    say("after the password", (status, loc.split("?")[0][-60:], title.group(1).strip() if title else "",
                               "Invalid username or password" in page, f"{time.time() - started:.1f} s"))
    log = subprocess.run(["docker", "logs", "--since", "20s", "keycloak"], capture_output=True, text=True)
    say("Keycloak's log", [line[-150:] for line in (log.stdout + log.stderr).splitlines() if "fabric:" in line][-3:])


def after(v, s):
    kc, realm = keycloak_admin(v, s)
    say("a Kerberos ticket with the password she knows", ticket(v))
    say("the person in the directory", person_state())
    users = kc.call("GET", f"/{realm}/users?username={PERSON}&exact=true")[1]
    say("Keycloak reads the mark", [(u["username"], (u.get("attributes") or {}).get(MARK)) for u in users])


if __name__ == "__main__":
    vars_ = load_vars()
    secrets_ = load_secrets(v=vars_)
    step = sys.argv[1]
    if step == "signin":
        signin(vars_, secrets_, wrong="wrong" in sys.argv[2:])
    else:
        {"before": before, "swap": swap, "mark": mark, "after": after}[step](vars_, secrets_)
