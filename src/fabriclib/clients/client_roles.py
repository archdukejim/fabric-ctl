from fabriclib.clients.client_routes import client_permissions
from fabriclib.common.errors import ValidationError
from fabriclib.rbac.permissions import BUNDLES, PREFIX


def client_roles(roles):
    """Purpose: the roles a client is given, checked (manual 1.3.3.3.1): each one permission that a route open to
             clients needs, and no bundle, so a client never holds more than it can use and each operation is its own
             grant.
    Inputs:  roles — list of str: a permission ("dhcp:read"), with or without Keycloak's prefix ("fabric:dhcp:read").
    Returns: sorted list of permission names, without the prefix, each once.
    Fails:   ValidationError naming a role that is a bundle, or one outside the set, with the set.
    Feeds:   add_client, run_client_command."""
    allowed = client_permissions()
    out = set()
    for role in roles:
        name = str(role).strip()
        name = name[len(PREFIX):] if name.startswith(PREFIX) else name
        if name in BUNDLES or name == "fabric-console-admin":
            raise ValidationError(f"{name} is a bundle of fabric's roles for people: a client is given single "
                                  f"permissions ({', '.join(allowed)})")
        if name not in allowed:
            raise ValidationError(f"{name}: not a role a client may hold (a client may hold: {', '.join(allowed)})")
        out.add(name)
    return sorted(out)
