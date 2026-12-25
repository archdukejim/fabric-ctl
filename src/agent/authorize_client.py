import re

from fabriclib.clients.call_limit import LIMIT, PER_MINUTE
from fabriclib.clients.client_known import client_known
from fabriclib.clients.client_names import actor_of
from fabriclib.clients.client_routes import NOT_OPEN, client_may_call
from fabriclib.clients.verify_client_token import verify_client_token
from fabriclib.common.errors import ValidationError
from fabriclib.common.load_vars import load_vars
from fabriclib.rbac.required_permission import required_permission

API_HEADER = "X-Fabric-Api"         # set by the web control on a call that came through /api/ (manual 1.3.3.3.2)
ADDRESS_HEADER = "X-Fabric-Addr"    # the address that call came from, as the console's server saw it
ADDRESS_RE = re.compile(r"^[0-9A-Fa-f:.]{2,45}$")


def call_address(headers):
    """Purpose: the address a client's call came from, for its audit line (manual 1.3.3.3.4).
    Inputs:  headers — the request's headers (ADDRESS_HEADER, set by the web control from the console's server).
    Returns: str, an IP address as text, or "unknown" when none was passed or it is not one.
    Fails:   never.
    Feeds:   agent/handler (a client's audit line)."""
    address = str(headers.get(ADDRESS_HEADER) or "").strip()
    return address if ADDRESS_RE.match(address) else "unknown"


def authorize_client(method, route, token):
    """Purpose: decide whether a product's client may make this call (manual 1.3.3.3.2 to 1.3.3.3.4): its token
             verified as a client's (never as a person's), its calls a minute counted, the route marked for clients,
             the route's permission held, and the client still in the directory. The grant check follows inside the
             route's own function, as for a person.
    Inputs:  method — "GET" or "POST"; route — the segments after /v1/; token — the bearer token ("" when absent).
    Returns: (refusal, actor, permissions): refusal is None when allowed, else (status, error): 401 for no token, a
             bad one or a client the directory no longer has; 429 over the limit; 403 for a route not marked, not in
             the route table, or whose permission the client lacks; 503 when the directory cannot be asked (fail
             closed). actor is "client:<name>" once the token is verified, else None; permissions a set.
    Fails:   exceptions other than ValidationError (OSError from load_vars) propagate: the handler answers 500.
    Feeds:   agent/handler.py Handler.authorize."""
    v = load_vars()
    try:
        name, perms = verify_client_token(v, token)
    except ValidationError as exc:
        return (401, str(exc)), None, set()
    actor = actor_of(name)
    if not LIMIT.allow(name):
        return (429, f"too many calls: a client is held to {PER_MINUTE} a minute (manual 1.3.3.3.4)"), actor, perms
    need = required_permission(method, route)
    if need is None or not client_may_call(method, route):
        return (403, NOT_OPEN), actor, perms
    if need != "session" and need not in perms:
        return (403, f"you need the permission {need}"), actor, perms
    try:
        known = client_known(v, name)
    except ValidationError as exc:
        return (503, f"the directory cannot be asked about this client: {exc}"), actor, perms
    if not known:
        return (401, f"the client {name} is not one of this domain's: removed, or never made here"), actor, perms
    return None, actor, perms
