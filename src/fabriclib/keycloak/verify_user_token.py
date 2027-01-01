from fabriclib.common.errors import ValidationError
from fabriclib.keycloak.realm_verifier import realm_verifier


def verify_user_token(v, token):
    """Purpose: Check a signed-in person's Keycloak ID token in the agent itself and return its claims.
    Inputs:  v — fabric vars (via realm_verifier); token — the bearer token string ("" when absent).
    Returns: the verified claims (dict), with preferred_username and the `roles` claim.
    Fails:   ValidationError "not signed in" (no token); "sign-in token refused: <reason>" (OIDCError:
             signature, issuer, audience, expiry); "sign-in cannot be checked: <error>" (config or keys
             unreachable); "sign-in token has no user".
    Feeds:   agent/handler.py Handler.authorize (then required_permission, user_permissions).
    Notes:   RS256 signature against the realm's keys fetched over TLS pinned to the fabric root CA, issuer,
             audience (the web UI client), expiry. The web UI forwards the token with every call, so a
             compromised web UI container cannot act beyond a signed-in user's rights.
    """
    from webui.oidc import OIDCError
    if not token:
        raise ValidationError("not signed in")
    try:
        claims = realm_verifier(v).verify_id_token(token)
    except OIDCError as exc:
        raise ValidationError(f"sign-in token refused: {exc}")
    except (OSError, KeyError, ValueError) as exc:
        raise ValidationError(f"sign-in cannot be checked: {exc}")
    if not claims.get("preferred_username"):
        raise ValidationError("sign-in token has no user")
    return claims
