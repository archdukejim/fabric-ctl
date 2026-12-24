"""A product's client's names (manual 1.3.3.3.1): the name an administrator gives it, its Keycloak client and its
directory account (both `client-<name>`, apart from apps' `app-` and fabric's own `fabric-`), and the actor its calls
are recorded as (`client:<name>`: no person's or account's name holds a colon)."""
import re

from fabriclib.common.errors import ValidationError

PREFIX = "client-"
ACTOR = "client:"
NAME_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$")


def client_id(name):
    """Purpose: the Keycloak client id and directory account of a product's client.
    Inputs:  name — the client's name, e.g. "hearth-pxe": a DNS label of 1 to 40 lower-case letters, digits or dashes.
    Returns: str "client-<name>".
    Fails:   ValidationError for a name that is not one, or one that starts as fabric's own accounts do.
    Feeds:   add_client, show_client, rotate_client, remove_client."""
    name = str(name).strip()
    if not NAME_RE.match(name):
        raise ValidationError(f"{name!r}: a client's name is a DNS label, 1-40 lower-case letters, digits or dashes")
    if name.startswith("fabric"):
        raise ValidationError(f"{name}: names starting with fabric are fabric's own accounts'; give the client another")
    return PREFIX + name


def actor_of(name):
    """Purpose: how a client is named as a caller and in the audit log.
    Inputs:  name — the client's name.
    Returns: str "client:<name>".
    Fails:   never.
    Feeds:   agent/authorize_client."""
    return ACTOR + name


def name_of(azp):
    """Purpose: the client's name from the Keycloak client id its token was issued to.
    Inputs:  azp — str, the token's `azp`.
    Returns: str, or "" when it is no client's id.
    Fails:   never.
    Feeds:   verify_client_token, list_clients."""
    name = azp[len(PREFIX):] if isinstance(azp, str) and azp.startswith(PREFIX) else ""
    return name if NAME_RE.match(name) else ""
