from fabriclib.clients.client_names import client_id
from fabriclib.grants.grant_request import grant_request


def client_known(v, name, container="samba"):
    """Purpose: whether the directory still has a product's client (manual 1.3.3.3.4): asked at every call, so a
             client removed is refused at once, not when its token runs out.
    Inputs:  v — rendered vars (dc_name, deploy_base_dir); name — the client's name; container — the DC's container
             (tests name their own).
    Returns: bool.
    Fails:   ValidationError "the domain controller is not running" (the caller refuses the call: fail closed), or
             for a name that is not a client's.
    Feeds:   agent/authorize_client."""
    client_id(name)
    return bool(grant_request(v, {"op": "client", "name": name}, container).get("known"))
