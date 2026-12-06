from fabriclib.keycloak.quote import q

CLIENT_ID = "fabric-apps"
OFF = ("false", "off", "no", "0")


def _callbacks(v):
    """Purpose: the sign-in callbacks of the apps that require sign-in, one per app's name (manual 1.8.10.9).
    Inputs:  v — settings (domain, proxied_apps).
    Returns: sorted ["https://<app>.<domain>/oauth2/callback", ...].
    Fails:   never.
    Feeds:   ensure_apps_client."""
    domain = str(v.get("domain") or "")
    return sorted(f"https://{a['name']}.{domain}/oauth2/callback" for a in v.get("proxied_apps") or []
                  if isinstance(a, dict) and a.get("name") and str(a.get("enabled", True)).lower() not in OFF
                  and str(a.get("sign_in", True)).lower() not in OFF)


def ensure_apps_client(kc, realm, v, secret):
    """Purpose: converge the Keycloak client the proxied apps' sign-in gate signs people in with (manual 1.8.10.9):
             confidential, code flow only, exactly the callbacks of the apps that require sign-in now, and the
             person's directory groups in a `groups` claim of the ID token (each app's allowed groups are checked
             against it).
    Inputs:  kc — keycloak/admin_client Admin; realm — fabric's realm; v — settings (domain, proxied_apps); secret —
             the client secret (apps_oidc_secret).
    Returns: "created" or "updated" ("updated" for any client already there, even when nothing changed).
    Fails:   SystemExit from kc.call on an admin API error or a failed admin sign-in; OSError and ssl errors when
             Keycloak does not answer.
    Feeds:   proxy/sync_apps_gate (an apps Apply), keycloak/configure_keycloak (setup, while the gate is installed).
    Notes:   the realm's own browser flow, so the sign-in is the console's with its second factor where the realm
             asks one; no realm roles in its scope (fullScopeAllowed off): an app sees who signed in and their groups,
             nothing of fabric's permissions. The redirect URIs are replaced each time, so a removed app's callback
             goes with it."""
    uris = _callbacks(v)
    rep = {
        "clientId": CLIENT_ID, "name": "Proxied apps (sign-in gate)", "enabled": True, "protocol": "openid-connect",
        "publicClient": False, "clientAuthenticatorType": "client-secret", "secret": secret,
        "standardFlowEnabled": True, "implicitFlowEnabled": False, "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": False, "fullScopeAllowed": False,
        "redirectUris": uris, "webOrigins": sorted({u.rsplit("/oauth2/", 1)[0] for u in uris}),
    }
    _, found = kc.call("GET", f"/{q(realm)}/clients?clientId={q(CLIENT_ID)}")
    if found:
        cid = found[0]["id"]
        kc.call("PUT", f"/{q(realm)}/clients/{cid}", {**found[0], **rep})
        changed = "updated"
    else:
        kc.call("POST", f"/{q(realm)}/clients", rep)
        cid = kc.call("GET", f"/{q(realm)}/clients?clientId={q(CLIENT_ID)}")[1][0]["id"]
        changed = "created"
    _, mappers = kc.call("GET", f"/{q(realm)}/clients/{cid}/protocol-mappers/models")
    if not any(m.get("name") == "groups" for m in mappers):
        kc.call("POST", f"/{q(realm)}/clients/{cid}/protocol-mappers/models", {
            "name": "groups", "protocol": "openid-connect", "protocolMapper": "oidc-group-membership-mapper",
            "config": {"claim.name": "groups", "full.path": "false", "id.token.claim": "true",
                       "access.token.claim": "false", "userinfo.token.claim": "true"}})
    return changed
