from fabriclib.clients.client_names import PREFIX, name_of
from fabriclib.clients.client_routes import client_permissions
from fabriclib.common.errors import ValidationError
from fabriclib.keycloak.realm_verifier import realm_verifier
from fabriclib.rbac.permissions import PREFIX as ROLE_PREFIX


def verify_client_token(v, token):
    """Purpose: Check the access token of a product's client in the agent itself (manual 1.3.3.3.2, 1.3.3.3.7): the
             second verification, apart from a person's (keycloak/verify_user_token), so that neither passes as the
             other. Whether the directory still has the client is asked after it (clients/client_known).
    Inputs:  v — fabric vars (via realm_verifier); token — the bearer token string ("" when absent).
    Returns: (name, permissions) — the client's name, and the set of permissions its token's `roles` claim holds,
             limited to those a client can use (client_routes.client_permissions).
    Fails:   ValidationError "no token" (none sent); "token refused: <reason>" (signature, issuer, expiry, a person's
             token, a token of an app or of fabric's own clients); "the token cannot be checked: <error>" (the
             console's settings or the realm's keys unreachable).
    Feeds:   agent/authorize_client."""
    from webui.oidc import OIDCError
    if not token:
        raise ValidationError("no token")
    try:
        claims = realm_verifier(v).verify_client_token(token, PREFIX)
    except OIDCError as exc:
        raise ValidationError(f"token refused: {exc}")
    except (OSError, KeyError, ValueError, TypeError) as exc:
        raise ValidationError(f"the token cannot be checked: {exc}")
    name = name_of(claims.get("azp"))
    if not name:
        raise ValidationError("token refused: not issued to a client")
    usable = set(client_permissions())
    roles = claims.get("roles") or []
    held = {r[len(ROLE_PREFIX):] for r in roles if isinstance(r, str) and r.startswith(ROLE_PREFIX)}
    return name, held & usable
