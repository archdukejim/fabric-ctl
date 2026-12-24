import json
import os
import threading

_lock = threading.Lock()
_oidc = {}            # config path -> KeycloakOIDC (keeps its JWKS cache between requests)


def realm_verifier(v):
    """Purpose: The cached verifier of the realm's tokens, configured exactly like the web UI's: a person's ID token
             and a product's client's access token are checked against the same realm keys, each by its own rule.
    Inputs:  v — fabric vars: deploy_base_dir. Reads <base>/webui/config/webui.json "keycloak" (ip, port
             default 8443, hostname, realm, client_id) and the fabric root CA path.
    Returns: a webui.oidc.KeycloakOIDC, one per config path, kept for the process life (JWKS cache).
    Fails:   OSError if webui.json is missing; KeyError / ValueError (JSON) if it is malformed.
    Feeds:   verify_user_token, clients/verify_client_token.
    Notes:   cached for the life of the process: a changed webui.json needs an agent restart.
    """
    from webui.oidc import KeycloakOIDC              # fabric/lib/webui: the same verification the web UI uses
    from webui.tlsclient import TLSClient
    path = os.path.join(v["deploy_base_dir"], "webui", "config", "webui.json")
    with _lock:
        if path not in _oidc:
            with open(path) as f:
                kc = json.load(f)["keycloak"]
            ca = os.path.join(v["deploy_base_dir"], "stepca", "data", "certs", "root_ca.crt")
            _oidc[path] = KeycloakOIDC(TLSClient(kc["ip"], kc.get("port", 8443), kc["hostname"], ca),
                                       public_base=f"https://{kc['hostname']}", realm=kc["realm"],
                                       client_id=kc["client_id"], client_secret="", redirect_uri="")
        return _oidc[path]
