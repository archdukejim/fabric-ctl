"""`fabricctl sso` as a program runs it (manual 1.6.2.7, decision 2.1.6.122): the real command in a process of its own,
against the suite's Keycloak, so stdout is all a caller would read. Only the settings, the secrets and the audit log are
the test's, handed over in files. Used by run.py; run by itself it is that process:
    python3 tests/keycloak/sso_command.py <folder> add|list|remove …
"""
import base64
import json
import os
import subprocess
import sys
import urllib.parse

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
REDIRECT = "https://nas.lan.test/oidc/callback"
# what `add` and `remove` printed before --json was added (0.10.3)
ADD_TEXT = ("client id:     app-wiki\nclient secret: {secret}   (shown once: copy it now)\nissuer:        {issuer}\n"
            "discovery:     {issuer}/.well-known/openid-configuration\n"
            "groups claim:  groups (the person's domain groups, to map to the app's roles)\n")
REMOVE_TEXT = "app-wiki removed: the app can no longer sign people in\n"
EMPTY_TEXT = "no apps registered (fabricctl sso add <name> --redirect https://…)\n"


class SsoCommand:
    """Runs `fabricctl sso` with the test's settings."""

    def __init__(self, folder, settings, secrets):
        self.folder = os.path.join(folder, "sso-command")
        os.makedirs(self.folder, exist_ok=True)
        self.audit = os.path.join(self.folder, "audit")
        self.write("settings", settings)
        self.write("secrets", secrets)

    def write(self, name, value):
        path = os.path.join(self.folder, name)
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump(value, f)

    def __call__(self, *args):
        """(exit status, stdout, stderr)"""
        res = subprocess.run([sys.executable, os.path.abspath(__file__), self.folder, *args], capture_output=True,
                             text=True, env={**os.environ, "PYTHONPATH": os.path.join(REPO, "src"),
                                             "PYTHONIOENCODING": "utf-8"})
        return res.returncode, res.stdout, res.stderr


def _claims(token):
    part = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def _quiet(answer, status, reason):
    """Whether a refusal has its status, its reason on stderr and nothing on stdout."""
    return answer[0] == status and answer[1] == "" and reason in answer[2]


def check_answers(check, sso, oidc, issuer, token_path, sign_in):
    """Each command's answers. oidc — a TLS client to Keycloak; sign_in(url) — signs a person in with the
    authorization-code flow and returns the address Keycloak sends them back to."""
    # covers: cli:sso cli:sso.list +
    st, out, err = sso("list", "--json")
    check("sso list --json: [] when no app is registered", st == 0 and json.loads(out) == [], (st, out, err))
    st, out, err = sso("list")
    check("sso list: the text for none is as it was", st == 0 and out == EMPTY_TEXT, (st, out, err))

    # covers: cli:sso.add +
    st, out, err = sso("add", "nas", "--redirect", REDIRECT, "--json")
    app = json.loads(out) if st == 0 else {}
    secret = app.get("client_secret") or "?"
    check("sso add --json: one document, its six keys all strings", list(app) == [
        "name", "client_id", "client_secret", "issuer", "discovery", "groups_claim"]
        and all(isinstance(x, str) and x for x in app.values()) and app["name"] == "nas"
        and app["client_id"] == "app-nas" and app["issuer"] == issuer
        and app["discovery"] == f"{issuer}/.well-known/openid-configuration", (st, sorted(app), err))
    back = sign_in(f"{issuer}/protocol/openid-connect/auth?" + urllib.parse.urlencode({
        "client_id": app.get("client_id"), "response_type": "code", "scope": "openid", "redirect_uri": REDIRECT,
        "state": "s", "nonce": "n"}))
    code = urllib.parse.parse_qs(urllib.parse.urlsplit(back).query).get("code", [""])[0]
    st, body = oidc.request("POST", token_path, form={
        "grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT,
        "client_id": app.get("client_id"), "client_secret": secret})
    claims = _claims(body["id_token"]) if st == 200 else {}
    check("a person signs in to the app with the parsed values, their groups in the claim it names",
          back.startswith(REDIRECT) and claims.get("iss") == issuer and claims.get("preferred_username") == "hana"
          and isinstance(claims.get(app.get("groups_claim")), list), (st, back[:80], sorted(claims)))

    st, out, err = sso("list", "--json")
    check("sso list --json: the app and its redirects, never the secret", st == 0 and json.loads(out) == [
        {"name": "nas", "client_id": "app-nas", "redirects": [REDIRECT]}] and secret not in out + err, (st, out, err))

    # covers: cli:sso.add -
    check("refused, stdout empty: an app already registered", _quiet(
        sso("add", "nas", "--redirect", REDIRECT, "--json"), 1, "registered already"))
    check("refused, stdout empty: an http redirect, none, a bad name",
          _quiet(sso("add", "bad", "--redirect", "http://nas.lan.test/cb", "--json"), 1, "a redirect URL is https")
          and _quiet(sso("add", "bad", "--json"), 1, "give the app's redirect URL")
          and _quiet(sso("add", "Bad Name!", "--redirect", REDIRECT, "--json"), 1, "an app's name is"))
    check("...and none of them registered anything", [a["name"] for a in json.loads(sso("list", "--json")[1])] == ["nas"])
    # covers: cli:sso.remove -
    check("refused, stdout empty: removing an app that is not registered",
          _quiet(sso("remove", "gone", "--json"), 1, "no app named gone"))
    # covers: cli:sso cli:sso.list -
    check("a wrong command line: status 2, the usage on stderr, stdout empty", all(
        _quiet(sso(*args), 2, "usage:") for args in ((), ("show", "--json"), ("list", "extra", "--json"),
                                                     ("add", "--json"), ("remove", "--json"))))

    # covers: cli:sso.remove +
    st, out, err = sso("remove", "nas", "--json")
    check("sso remove --json: the app removed, and gone from the list", st == 0 and json.loads(out) == {
        "name": "nas", "client_id": "app-nas"} and json.loads(sso("list", "--json")[1]) == [], (st, out, err))

    st, out, err = sso("add", "wiki", "--redirect", "https://wiki.lan.test/cb")
    shown = out.split("client secret: ")[-1].split(" ")[0]
    check("without --json, add prints the text it did before", st == 0 and shown
          and out == ADD_TEXT.format(secret=shown, issuer=issuer), (st, out.replace(shown, "***"), err))
    st, out, err = sso("list")
    check("...list too", st == 0 and out == f"{'wiki':<20} {'app-wiki':<24} https://wiki.lan.test/cb\n", (st, out, err))
    st, out, err = sso("remove", "wiki")
    check("...and remove", st == 0 and out == REMOVE_TEXT, (st, out, err))

    with open(sso.audit) as f:
        audit = f.read()
    check("each change audited once, whichever way it answers, no secret in the log",
          [ln.split()[0] for ln in audit.splitlines()] == ["SSO_APP_ADD", "SSO_APP_REMOVE"] * 2
          and secret not in audit and shown not in audit, audit.replace(secret, "***").replace(shown, "***"))


def check_stopped(check, sso):
    """Keycloak stopped: each command fails with status 1, the reason on stderr, nothing on stdout."""
    for args in (("list",), ("add", "late", "--redirect", REDIRECT), ("remove", "late")):
        st, out, err = sso(*args, "--json")
        check(f"Keycloak stopped: sso {args[0]} --json has status 1, a reason on stderr, stdout empty",
              st == 1 and out == "" and err.strip(), (st, out, err[-200:]))


def _command(folder, argv):
    import fabriclib.keycloak.run_sso_command as mod

    def held(name):
        with open(os.path.join(folder, name)) as f:
            return json.load(f)

    def audit(actor, event, detail, source):
        with open(os.path.join(folder, "audit"), "a") as f:
            f.write(f"{event} {detail}\n")

    mod.load_vars = lambda: held("settings")
    mod.load_secrets = lambda v=None: held("secrets")
    mod.write_audit = audit
    return mod.run_sso_command(argv)


if __name__ == "__main__":
    sys.exit(_command(sys.argv[1], sys.argv[2:]))
