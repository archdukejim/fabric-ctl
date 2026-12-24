from fabriclib.clients.client_names import client_id
from fabriclib.clients.client_request import client_request
from fabriclib.common.errors import ValidationError
from fabriclib.keycloak.quote import q


def remove_client(kc, realm, v, name, container="samba"):
    """Purpose: a product's client gone at once (manual 1.3.3.3.4): its Keycloak client deleted, so it gets no new
             token, and its account deleted from the directory, so fabric-agent refuses the token it still holds
             without waiting for it to run out. Either half alone is removed too (a client left half made).
    Inputs:  kc — keycloak/admin_client Admin; realm — fabric's realm; v — vars (dc_name); name — the client's name;
             container — the DC's.
    Returns: {"name", "keycloak": bool, "directory": bool} — what was there to remove.
    Fails:   ValidationError for a bad name, no such client in either, or the DC not running (nothing removed then:
             the directory is asked first); SystemExit from kc.call.
    Feeds:   run_client_command (`fabricctl client remove`)."""
    cid = client_id(name)
    gone = client_request(v, {"op": "remove", "name": name}, container)["removed"]
    found = kc.call("GET", f"/{q(realm)}/clients?clientId={q(cid)}")[1]
    if found:
        kc.call("DELETE", f"/{q(realm)}/clients/{found[0]['id']}")
    if not gone and not found:
        raise ValidationError(f"no client {name} (fabricctl client list)")
    return {"name": name, "keycloak": bool(found), "directory": gone}
