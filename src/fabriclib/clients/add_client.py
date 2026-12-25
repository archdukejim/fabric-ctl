from fabriclib.clients.client_names import client_id
from fabriclib.clients.client_request import client_request
from fabriclib.clients.client_roles import client_roles
from fabriclib.common.errors import ValidationError
from fabriclib.keycloak.app_client_id import PREFIX as APP_PREFIX
from fabriclib.keycloak.quote import q
from fabriclib.rbac.permissions import PREFIX as ROLE_PREFIX

TOKEN_SECONDS = "300"           # a client's token lasts five minutes and is not refreshed (manual 1.3.3.3.2)


def _keycloak_client(kc, realm, cid, name, description, roles):
    """Purpose: the client's Keycloak side: a confidential client with a service account and no other way to a token
             (no sign-in flow, no password grant), its tokens five minutes long, holding exactly the given roles in a
             `roles` claim of its access token.
    Inputs:  kc — keycloak/admin_client Admin; realm — fabric's realm; cid — "client-<name>"; name, description —
             str; roles — permission names.
    Returns: str, the secret Keycloak made.
    Fails:   SystemExit from kc.call on an admin API error.
    Feeds:   add_client."""
    kc.call("POST", f"/{q(realm)}/clients", {
        "clientId": cid, "name": f"{name} (a product's client)", "description": description, "enabled": True,
        "protocol": "openid-connect", "publicClient": False, "clientAuthenticatorType": "client-secret",
        "standardFlowEnabled": False, "implicitFlowEnabled": False, "directAccessGrantsEnabled": False,
        "serviceAccountsEnabled": True, "fullScopeAllowed": False, "redirectUris": [], "webOrigins": [],
        "attributes": {"access.token.lifespan": TOKEN_SECONDS}})
    internal = kc.call("GET", f"/{q(realm)}/clients?clientId={q(cid)}")[1][0]["id"]
    kc.call("POST", f"/{q(realm)}/clients/{internal}/protocol-mappers/models", {
        "name": "realm roles", "protocol": "openid-connect", "protocolMapper": "oidc-usermodel-realm-role-mapper",
        "config": {"claim.name": "roles", "multivalued": "true", "jsonType.label": "String",
                   "id.token.claim": "false", "access.token.claim": "true", "userinfo.token.claim": "false"}})
    reps = [kc.call("GET", f"/{q(realm)}/roles/{q(ROLE_PREFIX + r)}")[1] for r in roles]
    if reps:
        account = kc.call("GET", f"/{q(realm)}/clients/{internal}/service-account-user")[1]["id"]
        kc.call("POST", f"/{q(realm)}/users/{account}/role-mappings/realm", reps)
        kc.call("POST", f"/{q(realm)}/clients/{internal}/scope-mappings/realm", reps)
    return kc.call("GET", f"/{q(realm)}/clients/{internal}/client-secret")[1]["value"]


def add_client(kc, realm, v, name, roles, description="", container="samba"):
    """Purpose: make a product's client (manual 1.3.3.3.1): its account in the directory's OU=service-accounts and
             its Keycloak client with a service account, holding the given roles. The account is made first; if
             Keycloak then refuses, it is removed again, so nothing is left half made.
    Inputs:  kc — keycloak/admin_client Admin; realm — fabric's realm; v — vars (hostname_keycloak, dc_name); name —
             the client's name; roles — list of str (client_roles); description — str; container — the DC's.
    Returns: {"name", "client_id", "secret", "token_url", "roles"} — the secret once, never kept by fabric.
    Fails:   ValidationError for a bad name or role, a name a person, a group, a machine, an app, one of fabric's own
             accounts or another client has (each named), or the DC not running; SystemExit from kc.call.
    Feeds:   run_client_command (`fabricctl client add`)."""
    cid = client_id(name)
    name = cid.removeprefix("client-")
    held = client_roles(roles)
    for taken, what in ((cid, f"a client {name} exists (fabricctl client remove {name} first)"),
                        (APP_PREFIX + name, f"{name} is the name of a single sign-on app (fabricctl sso list): "
                                            "give the client another")):
        if kc.call("GET", f"/{q(realm)}/clients?clientId={q(taken)}")[1]:
            raise ValidationError(what)
    client_request(v, {"op": "add", "name": name, "description": description}, container)
    try:
        secret = _keycloak_client(kc, realm, cid, name, description, held)
    except BaseException:                   # Keycloak refused, or the run was stopped: the account does not stay
        found = kc.call("GET", f"/{q(realm)}/clients?clientId={q(cid)}", allow=(400, 401, 403, 404, 500, 502, 503))
        if found[0] == 200 and found[1]:
            kc.call("DELETE", f"/{q(realm)}/clients/{found[1][0]['id']}", allow=(404,))
        client_request(v, {"op": "remove", "name": name}, container)
        raise
    return {"name": name, "client_id": cid, "secret": secret, "roles": held,
            "token_url": f"https://{v['hostname_keycloak']}/realms/{realm}/protocol/openid-connect/token"}
