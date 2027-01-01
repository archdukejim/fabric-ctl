"""What a product's client may call (manual 1.3.3.3.3): a second list beside the route table's permissions
(rbac/required_permission). A route without this mark answers a client 403 whatever its roles; a route joins the list
by a decision of its own, with its tests."""
from fabriclib.rbac.required_permission import required_permission

GET = (
    ("version",), ("endpoints",), ("dhcp",),
    ("networks",), ("networks", "*"), ("networks", "*", "export"),
    ("ipam", "options", "*"), ("ipam", "options", "*", "*"),
)
# never the site's block, a network's access row, scans, a sync, classes or option definitions; never /v1/apply or
# the held changes of the console's pages: a client's change applies when called
POST = (
    ("networks", "*", "vlans"), ("networks", "*", "vlans", "*"), ("networks", "*", "vlans", "*", "delete"),
    ("networks", "*", "subnets"), ("networks", "*", "subnets", "*"), ("networks", "*", "subnets", "*", "delete"),
    ("networks", "*", "ranges"), ("networks", "*", "ranges", "delete"),
    ("networks", "*", "addresses"), ("networks", "*", "addresses", "*"), ("networks", "*", "addresses", "*", "delete"),
    ("ipam", "netboot"), ("ipam", "options"),
)
OPTION_SCOPES = ("subnet", "address")       # POST /v1/ipam/options, for a client: never the domain's or a site's set
NOT_OPEN = "this route is not open to products' clients (manual 1.3.3.3.3)"


def _matches(pattern, route):
    """Purpose: whether a route is the one a pattern names ("*" is any one segment).
    Inputs:  pattern — tuple of segments; route — tuple of segments.
    Returns: bool.
    Fails:   never.
    Feeds:   client_may_call."""
    return len(pattern) == len(route) and all(p == "*" or p == r for p, r in zip(pattern, route))


def client_may_call(method, route):
    """Purpose: whether a route is marked for clients.
    Inputs:  method — "GET" or "POST"; route — the segments after /v1/.
    Returns: bool.
    Fails:   never (another method, an unknown route: False).
    Feeds:   agent/authorize_client."""
    marks = GET if method == "GET" else POST if method == "POST" else ()
    return any(_matches(p, tuple(route)) for p in marks)


def client_body_refused(route, data):
    """Purpose: what a marked route still refuses a client by its body: DHCP options on anything but a subnet or an
             address (the domain's set, a site's and a class's are an administrator's).
    Inputs:  route — the segments after /v1/; data — the parsed body.
    Returns: str saying why, or "".
    Fails:   never.
    Feeds:   agent/handler (a client's POST)."""
    if list(route) == ["ipam", "options"] and str(data.get("scope") or "") not in OPTION_SCOPES:
        return "a client sets DHCP options on a subnet or an address only (scope: subnet or address; manual 1.3.3.3.3)"
    return ""


def client_routes():
    """Purpose: the routes clients may call in this version, for a product to check before it starts (manual
             1.3.3.3.2): each with the permission it needs.
    Inputs:  none.
    Returns: list of {"method", "route" ("/v1/…", "*" for a name), "needs" (a permission, or "any client")}.
    Fails:   never.
    Feeds:   agent/handler (GET /v1/version, for a client)."""
    out = []
    for method, marks in (("GET", GET), ("POST", POST)):
        for pattern in marks:
            need = required_permission(method, pattern)
            out.append({"method": method, "route": "/v1/" + "/".join(pattern),
                        "needs": "any client" if need == "session" else need})
    return out


def client_permissions():
    """Purpose: the permissions a client can use: those the marked routes need, and no other (a client is never given
             one it could not use).
    Inputs:  none.
    Returns: sorted list of permission names.
    Fails:   never.
    Feeds:   client_roles, verify_client_token."""
    return sorted({r["needs"] for r in client_routes()} - {"any client"})
