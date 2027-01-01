"""The rebuild campaign's app (manual 3.1.5.NEW-rebuild-campaign, design 1.3.7.16.5): a web app behind a proxy that
signs people in through fabric, as a client with a secret. It is set up once against the old install and never
touched again: after the rebuild it must still sign a carried person in, with the secret it has.

    python3 rebuild_app.py --issuer https://sso.<domain>/realms/<realm> --client rebuild-app \
        --secret-file /root/client-secret --ca /root/fabric-root.crt [--port 9000]

POST /login (form: username, password) asks the realm for a token with the client's secret and answers with who the
token says signed in: 200 {"user", "email", "groups", "roles"}, or 401 {"error"} with the realm's own reason. The
secret is read from its file at each sign-in and never printed; nothing is logged. Standard library only."""
import argparse
import base64
import json
import ssl
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer


def claims(token):
    """Purpose: what a token says, unverified: the realm itself gave it to this app over TLS a moment ago.
    Inputs:  token — a JWT.
    Returns: dict of its claims ({} when it is not a JWT).
    Fails:   never.
    Feeds:   sign_in."""
    try:
        body = token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    except (IndexError, ValueError):
        return {}


def sign_in(opts, username, password):
    """Purpose: one sign-in through fabric: the realm's token for a person, asked with the client's secret.
    Inputs:  opts — the arguments (issuer, client, secret_file, ca); username, password — what the person typed.
    Returns: (status, dict): 200 with who signed in, or 401 with the realm's error.
    Fails:   never: a realm that does not answer is 502 with why.
    Feeds:   App.do_POST."""
    with open(opts.secret_file) as f:
        secret = f.read().strip()
    form = urllib.parse.urlencode({"grant_type": "password", "client_id": opts.client, "client_secret": secret,
                                   "username": username, "password": password, "scope": "openid"}).encode()
    context = ssl.create_default_context(cafile=opts.ca)
    try:
        with urllib.request.urlopen(opts.issuer + "/protocol/openid-connect/token", form, 20, context=context) as r:
            token = json.load(r)
    except urllib.error.HTTPError as e:
        try:
            said = json.load(e)
        except ValueError:
            said = {}
        return 401, {"error": said.get("error_description") or said.get("error") or f"the realm answered {e.code}"}
    except (OSError, ValueError) as e:
        return 502, {"error": f"the realm did not answer: {e}"}
    who = claims(token.get("access_token", ""))
    return 200, {"user": who.get("preferred_username"), "email": who.get("email"),
                 "groups": sorted(who.get("groups") or []),
                 "roles": sorted((who.get("realm_access") or {}).get("roles") or [])}


class App(BaseHTTPRequestHandler):
    opts = None

    def answer(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.answer(200, {"app": "rebuild-app"})

    def do_POST(self):
        if self.path != "/login":
            return self.answer(404, {"error": "only /login"})
        size = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(min(size, 8192)).decode("utf-8", "replace"))
        username, password = (form.get("username") or [""])[0], (form.get("password") or [""])[0].strip()
        if not username or not password:
            return self.answer(400, {"error": "username and password"})
        self.answer(*sign_in(self.opts, username, password))

    def log_message(self, *args):       # a sign-in's form is never logged
        pass


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for name in ("--issuer", "--client", "--secret-file", "--ca"):
        p.add_argument(name, required=True)
    p.add_argument("--port", type=int, default=9000)
    App.opts = p.parse_args()
    HTTPServer(("127.0.0.1", App.opts.port), App).serve_forever()
