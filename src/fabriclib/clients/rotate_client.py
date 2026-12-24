from fabriclib.clients.client_names import client_id
from fabriclib.common.errors import ValidationError
from fabriclib.keycloak.quote import q


def rotate_client(kc, realm, name):
    """Purpose: a client's secret made again by Keycloak (manual 1.3.3.3.1): the old one stops getting tokens at
             once; a token already given runs out within its five minutes.
    Inputs:  kc — keycloak/admin_client Admin; realm — fabric's realm; name — the client's name.
    Returns: str, the new secret (once; never kept by fabric).
    Fails:   ValidationError for a bad name or no such client; SystemExit from kc.call.
    Feeds:   run_client_command (`fabricctl client rotate`)."""
    cid = client_id(name)
    found = kc.call("GET", f"/{q(realm)}/clients?clientId={q(cid)}")[1]
    if not found:
        raise ValidationError(f"no client {name} (fabricctl client list)")
    return kc.call("POST", f"/{q(realm)}/clients/{found[0]['id']}/client-secret")[1]["value"]
