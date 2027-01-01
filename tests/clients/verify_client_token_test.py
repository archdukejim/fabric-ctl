#!/usr/bin/env python3
"""A client's access token verified (clients/verify_client_token, webui/oidc.verify_client_token; manual 1.3.3.3.2,
1.3.3.3.7): a real RS256 signature made with openssl and checked against the realm's key, and each token that must
not pass as a client's: a person's ID token, a person's access token, an app's token, another realm's, an expired
one, one changed after signing, one signed with another key. The realm's keys are served by a stand-in for Keycloak's
JWKS address (this file tests the rule; a real Keycloak's token is tests/keycloak/run.py's).
    python3 tests/clients/verify_client_token_test.py      (needs openssl)
"""
import base64
import json
import os
import subprocess
import tempfile
import time

from _checks import ROOT, check, done, refused  # noqa: F401
import fabriclib.clients.verify_client_token as mod
from webui.oidc import KeycloakOIDC

ISSUER = "https://sso.lan.test/realms/lan.test"
TMP = tempfile.mkdtemp()


def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def key(name):
    path = os.path.join(TMP, name)
    subprocess.run(["openssl", "genrsa", "-out", path, "2048"], check=True, capture_output=True)
    out = subprocess.run(["openssl", "rsa", "-in", path, "-noout", "-modulus"], check=True, capture_output=True,
                         text=True).stdout
    return path, int(out.strip().split("=")[1], 16)


def sign(claims, path, kid="k1", alg="RS256"):
    head = b64u(json.dumps({"alg": alg, "kid": kid, "typ": "JWT"}).encode())
    body = b64u(json.dumps(claims).encode())
    signature = subprocess.run(["openssl", "dgst", "-sha256", "-sign", path], input=f"{head}.{body}".encode(),
                               check=True, capture_output=True).stdout
    return f"{head}.{body}.{b64u(signature)}"


class Realm:
    """Keycloak's JWKS address, answering with one key."""

    def __init__(self, modulus):
        self.modulus = modulus

    def request(self, method, path, **_):
        return 200, {"keys": [{"kid": "k1", "kty": "RSA", "use": "sig",
                               "n": b64u(self.modulus.to_bytes(256, "big")), "e": b64u((65537).to_bytes(3, "big"))}]}


REALM_KEY, MODULUS = key("realm.key")
OTHER_KEY, _ = key("other.key")
oidc = KeycloakOIDC(Realm(MODULUS), public_base="https://sso.lan.test", realm="lan.test", client_id="fabric-webui",
                    client_secret="", redirect_uri="")
mod.realm_verifier = lambda v: oidc
NOW = int(time.time())


def token(path=REALM_KEY, **changes):
    claims = {"iss": ISSUER, "typ": "Bearer", "azp": "client-hearth-pxe", "sub": "sa", "iat": NOW, "exp": NOW + 300,
              "preferred_username": "service-account-client-hearth-pxe",
              "roles": ["fabric:dhcp:read", "fabric:dhcp:write", "default-roles-lan.test", "offline_access"]}
    claims.update(changes)
    return sign({k: v for k, v in claims.items() if v is not None}, path)


check("a client's token: its name and the permissions its roles claim holds",
      mod.verify_client_token({}, token()) == ("hearth-pxe", {"dhcp:read", "dhcp:write"}))
check("...without the user name claim it still passes (the client's id decides)",
      mod.verify_client_token({}, token(preferred_username=None))[0] == "hearth-pxe")
check("roles a client can never use are dropped, an administrator's bundle and a person's permission included",
      mod.verify_client_token({}, token(roles=["fabric-console-admin", "fabric:people:reset", "fabric:dns:write",
                                               "fabric:endpoints:read", 7, None]))[1] == {"endpoints:read"})
check("no roles claim: no permission", mod.verify_client_token({}, token(roles=None))[1] == set())
for name, bad, words in (
        ("no token", "", "no token"),
        ("a person's ID token of the console", token(typ="ID", azp="fabric-webui", aud="fabric-webui",
                                                     preferred_username="alice"), "not an access token"),
        ("a token with no type", token(typ=None), "not an access token"),
        ("a person's access token of the console's client", token(azp="fabric-webui", preferred_username="alice"),
         "not issued to a client"),
        ("a single sign-on app's token", token(azp="app-proxmox", preferred_username="service-account-app-proxmox"),
         "not issued to a client"),
        ("a token naming no client", token(azp=None), "not issued to a client"),
        ("a bare prefix", token(azp="client-", preferred_username="service-account-client-"), "not issued to a client"),
        ("a client id that is no name",
         token(azp="client-Bad Name", preferred_username="service-account-client-Bad Name"),
         "not issued to a client"),
        ("a person's token got through a client's Keycloak client", token(preferred_username="alice"),
         "not a client's own token"),
        ("another realm's token", token(iss="https://sso.lan.test/realms/other"), "issuer mismatch"),
        ("an expired token", token(exp=NOW - 120), "token expired"),
        ("a token with no expiry", token(exp=None), "token expired"),
        ("a token from the future", token(iat=NOW + 600), "issued in the future"),
        ("a token signed with another key", token(OTHER_KEY), "bad token signature"),
        ("an unsigned token (alg none)", ".".join(sign({"iss": ISSUER}, REALM_KEY, alg="none").split(".")[:2]) + ".",
         "unexpected alg"),
        ("not a token", "abc", "malformed token"),
        ("three parts that are not JSON", "a.b.c", "malformed token")):
    why = refused(mod.verify_client_token, {}, bad)
    check(f"refused: {name} ({words})", words in why, why)
head, body, signature = token().split(".")
forged = b64u(json.dumps({"iss": ISSUER, "typ": "Bearer", "azp": "client-hearth-pxe", "exp": NOW + 300,
                          "roles": ["fabric:dhcp:write"]}).encode())
check("refused: claims changed after signing", "bad token signature" in refused(
    mod.verify_client_token, {}, f"{head}.{forged}.{signature}"))
try:
    oidc.verify_id_token(token())
    passed = "passed"
except Exception as exc:
    passed = str(exc)
check("a client's token never passes as a person's: the ID-token check refuses it (audience)",
      passed == "audience mismatch", passed)


def unreachable(v):
    raise OSError("no route to Keycloak")


mod.realm_verifier = unreachable
check("refused, said: the realm's keys cannot be fetched",
      "cannot be checked" in refused(mod.verify_client_token, {}, token()))
done()
