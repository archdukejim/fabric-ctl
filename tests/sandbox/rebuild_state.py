"""The rebuild test's state on a set-up install (tests/sandbox/rebuild.sh, and the lab's rebuild campaign,
tests/lab/rebuild_campaign.sh), as root on the fabric host:
    python3 rebuild_state.py prepare    a person with a password of her own, an admin's group, and what an admin
                                        made by hand in Keycloak: a client with a secret, an identity provider
    python3 rebuild_state.py read       what must be the same after the rebuild, as JSON
    python3 rebuild_state.py retheme    another site theme and another for the person, in place of theirs
    python3 rebuild_state.py rekey      on the rebuilt install: the carried person's Kerberos keys (1.3.7.16.3), as
                                        JSON: no ticket and the mark before; a wrong password at Keycloak's form
                                        changes nothing; one sign-in there gives a ticket and removes the mark
    python3 rebuild_state.py rekey-cases   the same mark, with a read-only directory link and with a second factor
The person's password is read from /root/person-pw and the client's secret from /root/client-secret (0600, made by
the test); neither is printed. prepare keeps the password Keycloak reads the old directory with in
/root/old-directory-pw (0600): read proves it opens nothing afterwards. REBUILD_CAMS and REBUILD_CAM name the
plan's subnet and address where the sandbox's do not fit (the lab)."""
import base64
import contextlib
import hashlib
import hmac
import html
import json
import os
import re
import struct
import subprocess
import sys
import time
import urllib.parse

sys.path[0:0] = ["/opt/fabric/lib", "/opt/fabric/lib/webui"]
from fabriclib.common.load_vars import load_vars  # noqa: E402
from fabriclib.directory.add_machine import add_machine  # noqa: E402
from fabriclib.directory.create_person import create_person  # noqa: E402
from fabriclib.directory.list_machines import list_machines  # noqa: E402
from fabriclib.directory.run_op import run_op  # noqa: E402
from fabriclib.grants.add_grant import add_grant  # noqa: E402
from fabriclib.ipam.add_address import add_address  # noqa: E402
from fabriclib.ipam.add_vlan import add_vlan  # noqa: E402
from fabriclib.ipam.common.site_plan import site_plan  # noqa: E402
from fabriclib.ipam.read_plan import read_plan  # noqa: E402
from fabriclib.ipam.rules.set_access import set_access  # noqa: E402
from fabriclib.keycloak.keycloak_admin import keycloak_admin  # noqa: E402
from fabriclib.secrets.load_secrets import load_secrets  # noqa: E402

PERSON, GROUP, CLIENT, IDP, GRANT = "alice", "crew", "rebuild-app", "rebuild-idp", "crew-desks"
CAMS, CAM = os.environ.get("REBUILD_CAMS", "10.81.20.0/24"), os.environ.get("REBUILD_CAM", "10.81.20.5")
OLD_PW = "/root/old-directory-pw"
SAMDB = "import json, sys; sys.path.insert(0, '/fabric'); G = json.load(sys.stdin)\n" \
        "from open_samdb import open_samdb; samdb, lp = open_samdb('/data/etc/smb.conf')\n"
BIND = """
from samba.credentials import Credentials, DONT_USE_KERBEROS
from samba.samdb import SamDB
c = Credentials(); c.guess(lp); c.set_username(G['user']); c.set_password(G['password'])
c.set_kerberos_state(DONT_USE_KERBEROS)
try:
    SamDB(url='ldap://127.0.0.1', credentials=c, lp=lp).search(base='', scope=0, attrs=['dnsHostName'])
    print('signed-in')
except Exception:
    print('refused')
"""
PWD_SET = """
import ldb
r = samdb.search(base=str(samdb.domain_dn()), scope=ldb.SCOPE_SUBTREE,
                 expression='(sAMAccountName=%s)' % G['name'], attrs=['pwdLastSet'])
print(str(r[0]['pwdLastSet'][0]) if r else '')
"""
MARK = """
import ldb
r = samdb.search(base=str(samdb.domain_dn()), scope=ldb.SCOPE_SUBTREE,
                 expression='(sAMAccountName=%s)' % G['name'], attrs=['objectClass'])[0]
msg = ldb.Message(r.dn)
if 'fabricCarried' not in [str(x) for x in r['objectClass']]:
    msg['objectClass'] = ldb.MessageElement(['fabricCarried'], ldb.FLAG_MOD_ADD, 'objectClass')
msg['fabricRekeyPending'] = ldb.MessageElement(['TRUE'], ldb.FLAG_MOD_REPLACE, 'fabricRekeyPending')
samdb.modify(msg)
print('marked')
"""
LOOK = """
import ldb
r = samdb.search(base=str(samdb.domain_dn()), scope=ldb.SCOPE_SUBTREE,
                 expression='(sAMAccountName=%s)' % G['name'], attrs=['uidNumber', 'gidNumber', 'memberOf', 'mail', 'member'])
print(json.dumps({a: sorted(str(x).split(',')[0] for x in r[0].get(a, [])) for a in
                  ('uidNumber', 'gidNumber', 'memberOf', 'mail', 'member')} if r else None))
"""


def secret(path):
    with open(path) as f:
        return f.read().strip()


def in_dc(code, given):
    """Python as root inside the DC, what it needs on stdin; its last line."""
    res = subprocess.run(["docker", "exec", "-i", "samba", "python3", "-c", SAMDB + code], input=json.dumps(given),
                         capture_output=True, text=True)
    return (res.stdout.strip().splitlines() or [res.stderr.strip()[-200:]])[-1]


def themes(v, save=None):
    """The site's theme and the person's, by name, as fabric's own database has them (1.9.8.16); save: {"site", "mine":
    a palette} saves them first. None on a release without themes (the lab rebuilds from a published one)."""
    try:
        from fabriclib.theme.new_theme import new_theme
        from fabriclib.theme.publish_site_theme import publish_site_theme
        from fabriclib.theme.read_kept_themes import read_kept_themes
        from fabriclib.theme.save_kept_theme import save_kept_theme
    except ImportError:
        return None
    for whose, palette in (save or {}).items():
        theme = save_kept_theme(whose, v["site_name"] if whose == "site" else PERSON, new_theme(palette), "test")
        if whose == "site":
            publish_site_theme(v, theme)
    kept = {whose: (theme or {}).get("name") for whose, theme in read_kept_themes(v["site_name"], PERSON).items()}
    with open(os.path.join(v["deploy_base_dir"], "nginx", "www", "shared", "theme.css")) as f:
        served = f.read()
    return {**kept, "served": bool(kept["site"]) and new_theme(kept["site"])["light"]["accent1"] in served}


def prepare(v, s):
    create_person(v, "test", PERSON, "Alice", "Test", f"{PERSON}@{v['domain']}", source="test")
    # a password she chose herself, as a change at first sign-in leaves it
    print(in_dc("samdb.setpassword('(sAMAccountName=%s)' % G['user'], G['password'], "
                "force_change_at_next_login=False)\nprint('password set')",
                {"user": PERSON, "password": secret("/root/person-pw")}))
    run_op(v, s, "create_group", {"name": GROUP, "description": "The crew"})
    run_op(v, s, "add_group_member", {"group": GROUP, "uid": PERSON})
    add_grant(v, "test", GRANT, {"description": "the crew at the desktops", "who": [GROUP],
                                 "where": ["machines-desktops"], "signin": ["keyboard", "remote"]}, source="test")
    # a host group of fabric's editor and a sudo rule on it, as the console makes them
    run_op(v, s, "create_host_group", {"name": "lab"})
    run_op(v, s, "add_sudo_rule", {"name": "crew-restart", "users": [f"%{GROUP}"],
                                   "commands": ["/usr/bin/systemctl"], "run_as": ["root"], "hosts": "hosts-lab"})
    # a machine of the old domain, as one made ahead of its join: the rebuild lists it as still to join (2.1.3.14)
    add_machine(v, "test", "lab-pc", source="test", secrets=s, type="desktop")
    # the address plan, which lives in the directory: a VLAN with its subnet, and an address published in DNS
    add_vlan(v, "test", "20", "cams", subnet=CAMS, dhcp=False, purpose="the cameras", source="test")
    add_address(v, "test", CAM, "static", name="cam1", owner="alice", dns=True, source="test")
    # what the cameras' VLAN reaches: a row the site keeps, which a rebuild must not lose (2.1.3.14)
    set_access(v, "test", "20", {"dns": "allow", "ntp": "allow"}, secrets=s, source="cli")
    kc, realm = keycloak_admin(v, s)
    kc.call("POST", f"/{realm}/clients",
            {"clientId": CLIENT, "secret": secret("/root/client-secret"), "publicClient": False,
             "directAccessGrantsEnabled": True, "redirectUris": ["https://app.example/cb"],
             "protocol": "openid-connect",
             # as an app that asks who is in which group: set by hand on the client, so it must be carried too
             "protocolMappers": [{
                 "name": "groups", "protocol": "openid-connect", "protocolMapper": "oidc-group-membership-mapper",
                 "config": {"claim.name": "groups", "full.path": "false", "id.token.claim": "true",
                            "access.token.claim": "true", "userinfo.token.claim": "true"}}]})
    kc.call("POST", f"/{realm}/identity-provider/instances",
            {"alias": IDP, "providerId": "oidc", "enabled": False,
             "config": {"clientId": "x", "clientSecret": "idp-" + secret("/root/client-secret"),
                        "authorizationUrl": "https://idp.example/a", "tokenUrl": "https://idp.example/t"}})
    fd = os.open(OLD_PW, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(s["ad_keycloak_password"] + "\n")
    themes(v, {"site": "Ember", "mine": "Harbor"})
    print("prepared")


def password_grant(v, realm):
    """The person signed in by password alone, as the hand-made client asks for her: (status, Keycloak's answer)."""
    from webui.tlsclient import TLSClient
    ca = os.path.join(v["deploy_base_dir"], "stepca", "data", "certs", "root_ca.crt")
    return TLSClient(v["ip_keycloak"], 8443, v["hostname_keycloak"], ca).request(
        "POST", f"/realms/{realm}/protocol/openid-connect/token",
        form={"grant_type": "password", "client_id": CLIENT, "client_secret": secret("/root/client-secret"),
              "username": PERSON, "password": secret("/root/person-pw")})


def read(v, s):
    kc, realm = keycloak_admin(v, s)
    known = secret("/root/client-secret")
    _, clients = kc.call("GET", f"/{realm}/clients?clientId={CLIENT}")
    have = kc.call("GET", f"/{realm}/clients/{clients[0]['id']}/client-secret")[1].get("value") if clients else None
    _, keys = kc.call("GET", f"/{realm}/keys")
    idp, _ = kc.call("GET", f"/{realm}/identity-provider/instances/{IDP}", allow=(404,))
    _, links = kc.call("GET", f"/{realm}/components?type=org.keycloak.storage.UserStorageProvider")
    ca = os.path.join(v["deploy_base_dir"], "stepca", "data", "certs", "root_ca.crt")
    # the person signs in through Keycloak with the password she knows: Keycloak binds to the directory as her
    status, token = password_grant(v, realm)
    with open(ca) as f:
        # by hand, not fabriclib's cert_fingerprint: this also runs on the release an install is rebuilt from
        # (the lab's OLD=published), and 0.11.0 has no such module
        der = re.search(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", f.read(), re.S).group(1)
        root = hashlib.sha256(base64.b64decode("".join(der.split()))).hexdigest().upper()
    try:                                    # the groups the token names her in, as the app reads them
        body = token["access_token"].split(".")[1]
        groups = sorted(json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))).get("groups") or [])
    except (KeyError, TypeError, IndexError, ValueError):
        groups = None
    plan = site_plan(read_plan(v, s, of=v["site_name"]), v["site_name"])
    cams = next((x for x in plan["subnets"] if x["cidr"] == CAMS), {})
    print(json.dumps({
        "ad_domain": v["ad_domain"], "root": root,
        "password policy": v.get("ad_password_policy"),
        "password policy in the domain": in_dc(
            "d = samdb.search(base=str(samdb.domain_dn()), scope=0, attrs=['minPwdLength', 'pwdHistoryLength'])[0]\n"
            "print(str(d['minPwdLength'][0]), str(d['pwdHistoryLength'][0]))", {}),
        # the access point's shared secret: compared, never printed
        "radius secret": hashlib.sha256(str((s.get("radius_secrets") or {}).get("ap-hall") or "").encode())
        .hexdigest()[:16] if (s.get("radius_secrets") or {}).get("ap-hall") else None,
        "person": json.loads(in_dc(LOOK, {"name": PERSON}) or "null"),
        # the domain's machines other than fabric's own hosts: one before the rebuild, none made by it
        "machines": sorted(m["name"] for m in list_machines(v, s) if not m["folder"].startswith("fabric-hosts")),
        "group": json.loads(in_dc(LOOK, {"name": GROUP}) or "null"),
        # the plan's entries as they were made, without what is the install's own (the site, the read's time)
        "plan": {"block": plan["block"], "vlan": [x for x in plan["vlans"] if x["id"] == 20],
                 "subnet": {k: cams.get(k) for k in ("name", "cidr", "vlan", "gateway", "dhcp", "id", "kind")},
                 "ranges": cams.get("ranges"), "addresses": cams.get("addresses"),
                 "rules": [r for r in plan.get("rules") or [] if r.get("net") == "20"]},
        "grant": json.loads(in_dc("from grant_store import read_grant\n"
                                  "print(json.dumps(read_grant(samdb, G['name'])))", {"name": GRANT}) or "null"),
        "sudo rule": json.loads(in_dc(
            "from list_sudo_rules import list_sudo_rules\n"
            "print(json.dumps({r['name']: {k: r[k] for k in ('kind', 'users', 'commands', 'run_as', 'host_group')}\n"
            "                  for r in list_sudo_rules(samdb, None, '')}.get(G['name'])))",
            {"name": "crew-restart"}) or "null"),
        # the group fabric computes for the grant: compiled after the carry, it holds who the grant reaches
        "grant reaches": (json.loads(in_dc(LOOK, {"name": f"grant-{GRANT}-who"}) or "null") or {}).get("member"),
        "person binds with her password": in_dc(BIND, {"user": PERSON, "password": secret("/root/person-pw")}),
        # the password Keycloak read the old directory with: it opens the old install's, and nothing after
        "old directory password binds": in_dc(BIND, {"user": f"fabric-keycloak-{v['dc_name']}",
                                                     "password": secret(OLD_PW)}) if os.path.exists(OLD_PW) else None,
        "client secret is the known one": have == known,
        "identity provider": idp == 200,
        "signing keys": sorted(k["kid"] for k in keys.get("keys") or [] if k.get("kid")),
        "directory link": [(c.get("config") or {}).get("usersDn") for c in links],
        "token groups": groups,
        "themes": themes(v),
        "token": [status, sorted(token)[:1] if isinstance(token, dict) else str(token)[:80],
                  (token.get("error_description") if isinstance(token, dict) else "")],
    }, indent=1))


def ticket(v):
    """Whether the DC gives the person a Kerberos ticket for the password she knows (kinit, the password on stdin)."""
    res = subprocess.run(["docker", "exec", "-i", "-e", "KRB5CCNAME=/tmp/rebuild-cc", "samba", "kinit",
                          f"{PERSON}@{v['ad_domain'].upper()}"], input=secret("/root/person-pw") + "\n",
                         capture_output=True, text=True)
    return res.returncode == 0


def otp(key):
    """A code of Keycloak's default authenticator policy: HMAC-SHA1, 6 digits, 30 s, the key's own bytes. Keycloak
    refuses a code twice, so this waits for the next one."""
    time.sleep(31 - time.time() % 30)
    mac = hmac.new(key.encode(), struct.pack(">Q", int(time.time() // 30)), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    return f"{(struct.unpack('>I', mac[off:off + 4])[0] & 0x7FFFFFFF) % 1000000:06d}"


def form_signin(v, password, second=None):
    """The person at Keycloak's own sign-in form, as a browser: the form fetched, then posted with its cookies.
    second: {} to go on through the second factor: its key is kept there ("key") and the pages seen ("seen").
    Returns (the form's status, the answer's status, whether the answer goes back to the app)."""
    from webui.tlsclient import PinnedHTTPSConnection
    realm = v.get("webui_realm") or v["domain"]
    ca = os.path.join(v["deploy_base_dir"], "stepca", "data", "certs", "root_ca.crt")
    cookies = {}

    def request(method, url, form=None):
        parts = urllib.parse.urlsplit(url)
        conn = PinnedHTTPSConnection(v["ip_keycloak"], 8443, v["hostname_keycloak"], ca)
        headers = {"Host": v["hostname_keycloak"], "X-Forwarded-Proto": "https",
                   "X-Forwarded-Host": v["hostname_keycloak"],
                   "Cookie": "; ".join(f"{k}={val}" for k, val in cookies.items())}
        body = urllib.parse.urlencode(form) if form is not None else None
        if body:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        conn.request(method, parts.path + ("?" + parts.query if parts.query else ""), body=body, headers=headers)
        res = conn.getresponse()
        for value in res.msg.get_all("Set-Cookie") or []:
            name, _, rest = value.partition("=")
            cookies[name] = rest.split(";")[0]
        return res.status, res.getheader("Location") or "", res.read().decode(errors="replace")

    query = urllib.parse.urlencode({"client_id": CLIENT, "redirect_uri": "https://app.example/cb",
                                    "response_type": "code", "scope": "openid"})
    first, _, page = request("GET", f"/realms/{realm}/protocol/openid-connect/auth?{query}")
    action = re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', page)
    if not action:
        return first, 0, False
    status, location, page = request("POST", html.unescape(action.group(1)),
                                  {"username": PERSON, "password": password, "credentialId": ""})
    for _ in range(6 if second is not None else 0):
        while status in (302, 303) and not location.startswith("https://app.example/cb"):
            status, location, page = request("GET", location)
        if status != 200:
            break
        action = re.search(r'<form[^>]*action="([^"]+)"', page)
        hidden = re.search(r'name="totpSecret"[^>]*value="([^"]+)"', page)
        if not action or not (hidden or 'name="otp"' in page):
            second.setdefault("seen", []).append("another page")
            break
        if hidden:
            second["key"] = html.unescape(hidden.group(1))
            second.setdefault("seen", []).append("set up")
            form = {"totp": otp(second["key"]), "totpSecret": second["key"], "userLabel": "rebuild test"}
        else:
            second.setdefault("seen", []).append("code")
            form = {"otp": otp(second["key"])}
        status, location, page = request("POST", html.unescape(action.group(1)), form)
    return first, status, location.startswith("https://app.example/cb")


def marked(v, s):
    """Whether the People page's list marks the person as still to sign in at fabric's page."""
    people = run_op(v, s, "list_people", {})
    return [u.get("rekey") for u in people.get("users", []) if u["uid"] == PERSON]


def rekey(v, s):
    kc, realm = keycloak_admin(v, s)
    flows = [e.get("providerId") for e in kc.call("GET", f"/{realm}/authentication/flows/fabric-signin/executions")[1]]
    out = {"password step": [p for p in flows if p and "password-form" in p],
           "ticket before": ticket(v), "marked before": marked(v, s),
           "pwdLastSet before": in_dc(PWD_SET, {"name": PERSON})}
    out["wrong password"] = form_signin(v, "not-" + secret("/root/person-pw"))
    out["ticket after a wrong password"] = ticket(v)
    out["marked after a wrong password"] = marked(v, s)
    out["sign-in"] = form_signin(v, secret("/root/person-pw"))
    out["ticket after"] = ticket(v)
    out["marked after"] = marked(v, s)
    out["pwdLastSet moved"] = in_dc(PWD_SET, {"name": PERSON}) != out.pop("pwdLastSet before")
    once = in_dc(PWD_SET, {"name": PERSON})
    out["second sign-in"] = form_signin(v, secret("/root/person-pw"))
    out["second sign-in set nothing"] = in_dc(PWD_SET, {"name": PERSON}) == once
    print(json.dumps(out, indent=1))


def quiet(fn):
    """fn with what fabric's own steps print sent to stderr, so stdout holds fn's JSON alone."""
    def run(v, s):
        with contextlib.redirect_stdout(sys.stderr):
            out = fn(v, s)
        print(json.dumps(out, indent=1))
    return run


def mark_again(kc, realm):
    """The person marked as carried, as carry_people_in leaves them, and Keycloak's copy of her dropped."""
    said = in_dc(MARK, {"name": PERSON})
    kc.call("POST", f"/{realm}/clear-user-cache", {})
    return said


def rekey_cases(v, s):
    """The two sign-ins 1.3.7.21 had not proven: behind a required second factor, and where the directory link is
    read-only, as at a child site. The link and the flow are put back as they were."""
    from fabriclib.keycloak.ensure_rekey_mapper import ensure_rekey_mapper       # here: prepare and read also run on
    from fabriclib.keycloak.ensure_signin_flows import ensure_signin_flows       # a release without them (the lab's)
    kc, realm = keycloak_admin(v, s)
    password = secret("/root/person-pw")
    flows = {**v, "signin_kerberos": bool(v.get("signin_kerberos")) and os.path.exists(      # as configure_keycloak
        os.path.join(v["deploy_base_dir"], "keycloak", "kerberos", "sso.keytab"))}
    out = {"marked": mark_again(kc, realm)}
    link = kc.call("GET", f"/{realm}/components?type=org.keycloak.storage.UserStorageProvider")[1][0]
    writable = link["config"]["editMode"]
    out["link before"] = writable
    once = in_dc(PWD_SET, {"name": PERSON})
    try:
        kc.call("PUT", f"/{realm}/components/{link['id']}",
                {**link, "config": {**link["config"], "editMode": ["READ_ONLY"]}})
        ensure_rekey_mapper(kc, realm, link["id"], False)
        out["read-only: sign-in"] = form_signin(v, password)
        out["read-only: marked after"] = marked(v, s)
        out["read-only: set nothing"] = in_dc(PWD_SET, {"name": PERSON}) == once
    finally:
        kc.call("PUT", f"/{realm}/components/{link['id']}", {**link, "config": {**link["config"], "editMode": writable}})
        ensure_rekey_mapper(kc, realm, link["id"], writable == ["WRITABLE"])
    second = {}
    try:
        ensure_signin_flows(kc, realm, {**flows, "signin_everyone_second_factor": "totp"})
        out["second factor: sign-in"] = form_signin(v, password, second)
        out["second factor: marked after"] = marked(v, s)
        out["second factor: set again"] = in_dc(PWD_SET, {"name": PERSON}) != once
        # and for someone who has the second factor already
        out["marked again"], once = mark_again(kc, realm), in_dc(PWD_SET, {"name": PERSON})
        out["with a code: sign-in"] = form_signin(v, password, second)
        out["with a code: marked after"] = marked(v, s)
        out["with a code: set again"] = in_dc(PWD_SET, {"name": PERSON}) != once
        out["pages"] = second.get("seen")
    finally:
        ensure_signin_flows(kc, realm, flows)
        # her authenticator removed again: with one, Keycloak refuses her password alone, which `read` signs in by
        out["password alone, with an authenticator"] = password_grant(v, realm)[0]
        user = kc.call("GET", f"/{realm}/users?username={PERSON}&exact=true")[1][0]["id"]
        for c in kc.call("GET", f"/{realm}/users/{user}/credentials")[1]:
            if c["type"] == "otp":
                kc.call("DELETE", f"/{realm}/users/{user}/credentials/{c['id']}")
        out["password alone, without"] = password_grant(v, realm)[0]
    out["ticket after"] = ticket(v)
    return out


if __name__ == "__main__":
    vars_ = load_vars()
    {"prepare": prepare, "read": read, "rekey": rekey, "rekey-cases": quiet(rekey_cases),
     "retheme": lambda v, s: print(json.dumps(themes(v, {"site": "Graphite", "mine": "Orchid"})))}[sys.argv[1]](vars_, load_secrets(v=vars_))
