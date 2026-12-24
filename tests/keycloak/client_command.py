"""`fabricctl client` as an administrator runs it (manual 1.3.3.3.1, 4.3.1.NEW-api-clients): the real command in a
process of its own, against the suite's Keycloak and DC. Only the settings, the secrets, the audit log, the folder a
secret's file goes to and the DC's container name are the test's, handed over in files. Then the token Keycloak
really gives the client, checked as fabric-agent checks it (agent/authorize_client), and the client removed while
that token still runs. Used by run.py; run by itself it is that process:
    python3 tests/keycloak/client_command.py <folder> add|list|show|rotate|remove …
"""
import base64
import json
import os
import stat
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class ClientCommand:
    """Runs `fabricctl client` with the test's settings."""

    def __init__(self, folder, settings, secrets, container):
        self.folder = os.path.join(folder, "client-command")
        os.makedirs(self.folder, exist_ok=True)
        self.audit = os.path.join(self.folder, "audit")
        self.secrets = os.path.join(self.folder, "secret-files")
        for name, value in (("settings", settings), ("secrets", secrets), ("container", container)):
            with open(os.open(os.path.join(self.folder, name), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
                json.dump(value, f)

    def __call__(self, *args):
        """(exit status, stdout, stderr)"""
        res = subprocess.run([sys.executable, os.path.abspath(__file__), self.folder, *args], capture_output=True,
                             text=True, env={**os.environ, "PYTHONPATH": os.path.join(REPO, "src"),
                                             "PYTHONIOENCODING": "utf-8"})
        return res.returncode, res.stdout, res.stderr

    def secret(self, name):
        """The secret in a client's file, and whether the file and its folder are root's alone."""
        path = os.path.join(self.secrets, f"{name}.secret")
        closed = (stat.S_IMODE(os.stat(path).st_mode) == 0o600
                  and stat.S_IMODE(os.stat(self.secrets).st_mode) == 0o700)
        with open(path) as f:
            return f.read().strip(), closed, path


def _claims(token):
    part = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def _refused(answer, words):
    """Whether a refusal has status 1, its reason on stderr and nothing on stdout."""
    return answer[0] == 1 and answer[1] == "" and words in answer[2]


def check_answers(check, cl, kc, realm, oidc, token_path, decide, in_dc, other_token, add_app, remove_app):
    """Each command's answers. kc — the Keycloak admin client; oidc — a TLS client to Keycloak; decide(method, route,
    token) — fabric-agent's decision on a client's call (authorize_client, its DC this suite's); in_dc(request) — one
    operation of the DC's client tool; other_token — a real token of another realm; add_app(name), remove_app(name)
    — a single sign-on app registered and unregistered."""
    R = f"/{realm}"

    def token(secret, grant="client_credentials", **more):
        return oidc.request("POST", token_path, form={"grant_type": grant, "client_id": "client-pxe",
                                                      "client_secret": secret, **more})

    # covers: cli:client cli:client.list +
    st, out, err = cl("list")
    check("client list: none yet, said", st == 0 and out.startswith("no clients"), (st, out, err))

    # covers: cli:client.add +
    st, out, err = cl("add", "pxe", "--role", "dhcp:read", "--role", "fabric:dhcp:write", "--description",
                      "boot server")
    secret, closed, path = cl.secret("pxe") if st == 0 else ("?", False, "")
    check("client add: made; its secret in a file root alone reads, named, and nowhere in what is printed",
          st == 0 and closed and len(secret) >= 16 and path in out and secret not in out + err
          and "client-pxe" in out and "dhcp:read, dhcp:write" in out and token_path in out, (st, out, err))
    rep = (kc.call("GET", f"{R}/clients?clientId=client-pxe")[1] or [{}])[0]
    check("...in Keycloak: a confidential client with a service account and no other way to a token, its tokens five "
          "minutes long, nothing in scope but its roles",
          rep.get("serviceAccountsEnabled") is True and rep.get("publicClient") is False
          and not rep.get("standardFlowEnabled") and not rep.get("directAccessGrantsEnabled")
          and not rep.get("implicitFlowEnabled") and rep.get("fullScopeAllowed") is False
          and (rep.get("attributes") or {}).get("access.token.lifespan") == "300" and not rep.get("redirectUris"), rep)
    check("...in the directory: its account", in_dc({"op": "list"}) == [
        {"name": "pxe", "description": "boot server", "groups": []}], in_dc({"op": "list"}))

    st_t, body = token(secret)
    access = body.get("access_token", "") if st_t == 200 else ""
    claims = _claims(access) if access else {}
    check("the client gets a token with its secret (the client-credentials grant): an access token of five minutes, "
          "its roles in it, no refresh token",
          st_t == 200 and claims.get("azp") == "client-pxe" and claims.get("typ") == "Bearer"
          and {"fabric:dhcp:read", "fabric:dhcp:write"} <= set(claims.get("roles") or [])
          and claims.get("exp", 0) - claims.get("iat", 0) == 300 and body.get("expires_in") == 300
          and "refresh_token" not in body, (st_t, sorted(claims), claims.get("roles"), sorted(body)))
    check("fabric-agent's decision on that token: verified as the client's against the realm's keys, its permissions "
          "read, the directory asked, the call allowed",
          decide("GET", ["networks"], access) == (None, "client:pxe", {"dhcp:read", "dhcp:write"})
          and decide("POST", ["networks", "lan", "subnets"], access)[0] is None
          and decide("GET", ["version"], access)[0] is None, decide("GET", ["networks"], access))
    check("...refused by it: a route not open to clients (403), a permission it was not given (403)",
          decide("GET", ["zones"], access)[0][0] == 403 and decide("POST", ["apply"], access)[0][0] == 403
          and decide("GET", ["endpoints"], access)[0] == (403, "you need the permission endpoints:read"),
          decide("GET", ["endpoints"], access))
    refusal = decide("GET", ["networks"], other_token)[0]
    check("...refused by it: a real token of another realm (401)", refusal and refusal[0] == 401, refusal)
    st_bad, _ = token("wrong-" + secret)
    st_pw, _ = token(secret, grant="password", username="hana", password="x")
    check("Keycloak refuses a wrong secret, and a person's password through the client (no such grant)",
          st_bad == 401 and st_pw in (400, 401), (st_bad, st_pw))

    # covers: cli:client.show cli:client.list +
    st, out, err = cl("show", "pxe")
    st2, out2, _ = cl("list")
    check("client show and list: its state, roles and groups, never the secret",
          st == 0 and st2 == 0 and out == out2 and "state:  ready" in out and "roles:  dhcp:read, dhcp:write" in out
          and "no grant reaches it" in out and "boot server" in out and secret not in out, (st, out, err))

    # covers: cli:client.add -
    add_app("wiki")
    for args, words in ((("add", "pxe"), "a client pxe exists"),
                        (("add", "ops", "--role", "fabric-console-admin"), "is a bundle of fabric's roles for people"),
                        (("add", "ops", "--role", "fabric-network-operator"), "is a bundle"),
                        (("add", "ops", "--role", "dns:write"), "not a role a client may hold"),
                        (("add", "ops", "--role", "people:reset"), "not a role a client may hold"),
                        (("add", "ops", "--role", "no:such"), "not a role a client may hold"),
                        (("add", "Bad Name!"), "a client's name is a DNS label"),
                        (("add", "fabric-agent-dc-0001"), "fabric's own accounts'"),
                        (("add", "hana"), "hana is the name of an account of the domain"),
                        (("add", "domain users"), "a client's name is a DNS label"),
                        (("add", "wiki"), "wiki is the name of a single sign-on app")):
        check(f"refused, nothing printed: client {' '.join(args)} ({words})", _refused(cl(*args), words), cl(*args)[2])
    remove_app("wiki")
    left = sorted(c["clientId"] for c in kc.call("GET", f"{R}/clients?max=1000")[1]
                  if c["clientId"].startswith("client-"))
    check("...and none of them made anything, in Keycloak or in the directory",
          left == ["client-pxe"] and [c["name"] for c in in_dc({"op": "list"})] == ["pxe"],
          (left, in_dc({"op": "list"})))
    # covers: cli:client.show cli:client.rotate cli:client.remove -
    check("refused: show, rotate and remove of a client that is not there",
          _refused(cl("show", "gone"), "no client gone") and _refused(cl("rotate", "gone"), "no client gone")
          and _refused(cl("remove", "gone"), "no client gone"))
    # covers: cli:client cli:client.list -
    check("a wrong command line: status 2, the usage on stderr, stdout empty", all(
        a[0] == 2 and a[1] == "" and "usage:" in a[2] for a in (cl(*args) for args in (
            (), ("add",), ("show",), ("rename", "pxe"), ("list", "extra"), ("add", "x", "--secret", "y")))))

    # covers: cli:client.rotate +
    st, out, err = cl("rotate", "pxe")
    rotated, closed, path = cl.secret("pxe") if st == 0 else ("?", False, "")
    check("client rotate: a new secret in the file, not printed; the old one gets no more tokens, the new one does",
          st == 0 and closed and rotated != secret and rotated not in out + err and path in out
          and token(secret)[0] == 401 and token(rotated)[0] == 200, (st, out, err))
    check("...and the token it already held still passes until it runs out (five minutes)",
          decide("GET", ["networks"], access)[0] is None)

    # covers: cli:client.remove +
    st, out, err = cl("remove", "pxe")
    check("client remove: gone from Keycloak and the directory; no new token",
          st == 0 and kc.call("GET", f"{R}/clients?clientId=client-pxe")[1] == [] and in_dc({"op": "list"}) == []
          and token(rotated)[0] in (400, 401), (st, out, err))
    refusal = decide("GET", ["networks"], access)[0]
    check("...and the token it still holds, not yet run out, is refused by fabric-agent at once (401: the directory "
          "no longer has the client)", refusal and refusal[0] == 401 and "not one of this domain's" in refusal[1],
          refusal)

    in_dc({"op": "add", "name": "half"})
    st, out, err = cl("list")
    check("a client only the directory has (left half made) is listed as such", st == 0 and "half" in out
          and "no Keycloak client" in out, (st, out, err))
    st, out, err = cl("remove", "half")
    check("...and removed like any other", st == 0 and in_dc({"op": "list"}) == [], (st, out, err))

    with open(cl.audit) as f:
        audit = f.read()
    check("each change audited once, no secret in the log, a refusal audited as nothing",
          [ln.split()[0] for ln in audit.splitlines()] == ["CLIENT_ADD", "CLIENT_ROTATE", "CLIENT_REMOVE",
                                                           "CLIENT_REMOVE"]
          and "client=pxe roles=dhcp:read,dhcp:write" in audit and secret not in audit and rotated not in audit,
          audit.replace(secret, "***").replace(rotated, "***"))


def check_stopped(check, cl):
    """Keycloak stopped: each command fails, the reason on stderr, nothing on stdout, nothing made."""
    for args in (("list",), ("add", "late", "--role", "dhcp:read"), ("rotate", "late"), ("remove", "late")):
        st, out, err = cl(*args)
        check(f"Keycloak stopped: client {args[0]} fails with a reason on stderr, stdout empty",
              st != 0 and out == "" and err.strip(), (st, out, err[-200:]))


def _command(folder, argv):
    import fabriclib.clients.run_client_command as mod

    def held(name):
        with open(os.path.join(folder, name)) as f:
            return json.load(f)

    def audit(actor, event, detail, source):
        with open(os.path.join(folder, "audit"), "a") as f:
            f.write(f"{event} {detail}\n")

    mod.load_vars = lambda: held("settings")
    mod.load_secrets = lambda v=None: held("secrets")
    mod.write_audit = audit
    return mod.run_client_command(argv, os.path.join(folder, "secret-files"), held("container"))


if __name__ == "__main__":
    sys.exit(_command(sys.argv[1], sys.argv[2:]))
