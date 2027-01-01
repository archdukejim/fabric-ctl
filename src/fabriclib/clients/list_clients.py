from fabriclib.clients.client_names import PREFIX, name_of
from fabriclib.clients.client_request import client_request
from fabriclib.keycloak.quote import q
from fabriclib.rbac.permissions import PREFIX as ROLE_PREFIX


def list_clients(kc, realm, v, container="samba"):
    """Purpose: the products' clients (manual 1.3.3.3.1), never their secrets: each with its roles (Keycloak) and the
             groups it is in (the directory), and what is missing when only one of the two has it, which fabric-agent
             refuses.
    Inputs:  kc — keycloak/admin_client Admin; realm — fabric's realm; v — vars (dc_name); container — the DC's.
    Returns: list of {"name", "client_id", "description", "roles", "groups", "state"}, by name; state is "ready",
             "no account in the directory" or "no Keycloak client".
    Fails:   ValidationError when the DC is not running; SystemExit from kc.call.
    Feeds:   run_client_command (`fabricctl client list`, `show`)."""
    accounts = {a["name"]: a for a in client_request(v, {"op": "list"}, container)}
    rows = {}
    for c in kc.call("GET", f"/{q(realm)}/clients?max=1000")[1]:
        name = name_of(c.get("clientId", ""))
        if not name:
            continue
        user = kc.call("GET", f"/{q(realm)}/clients/{c['id']}/service-account-user", allow=(400, 404))
        roles = kc.call("GET", f"/{q(realm)}/users/{user[1]['id']}/role-mappings/realm")[1] if user[0] == 200 else []
        account = accounts.pop(name, None)
        rows[name] = {"name": name, "client_id": c["clientId"],
                      "description": c.get("description") or (account or {}).get("description", ""),
                      "roles": sorted(r["name"][len(ROLE_PREFIX):] for r in roles or []
                                      if r.get("name", "").startswith(ROLE_PREFIX)),
                      "groups": (account or {}).get("groups", []),
                      "state": "ready" if account else "no account in the directory"}
    for name, account in accounts.items():
        rows[name] = {"name": name, "client_id": PREFIX + name, "description": account["description"], "roles": [],
                      "groups": account["groups"], "state": "no Keycloak client"}
    return [rows[n] for n in sorted(rows)]
