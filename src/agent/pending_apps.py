"""The Proxied apps page's held changes (manual 1.8.10.10, 1.8.10.12): which routes are its, how each reads on the
Review, the app each changes as read now, and the page's Apply."""
from agent.check_app_change import check_app_change
from fabriclib.common.errors import NotFound


def apps_page_of(route):
    """Purpose: whether a change is the Proxied apps page's: add (apps), change (apps/<name>), remove
             (apps/<name>/delete).
    Inputs:  route — the change's segments after /v1/.
    Returns: "apps", or None.
    Fails:   never.
    Feeds:   agent/pending_thing.pending_page_of."""
    if route[:1] == ["apps"] and (len(route) == 1 or len(route) == 2 or route[2:] == ["delete"]):
        return "apps"
    return None


def describe_apps(route, body):
    """Purpose: a held change of the Proxied apps page in a sentence ("Add proxied app grafana (grafana:3000)").
    Inputs:  route — segments after /v1/; body — its body.
    Returns: str.
    Fails:   never.
    Feeds:   agent/pending_thing.describe_change."""
    up = body.get("upstream") if isinstance(body.get("upstream"), dict) else {}
    at = f" ({up.get('host')}:{up.get('port')})" if up.get("host") else ""
    if len(route) == 1:
        return f"Add proxied app {body.get('name', '')}{at}"
    if route[2:] == ["delete"]:
        return f"Remove proxied app {route[1]}"
    new = str(body.get("name") or route[1]).lower()
    if set(body) == {"enabled"}:
        return f"{'Enable' if body['enabled'] else 'Disable'} proxied app {route[1]}"
    return f"Change proxied app {route[1]}" + (f" (renamed {new})" if new != route[1] else "") + at


def apps_state(route, body, v):
    """Purpose: the app a held change changes, as the settings hold it now (decision 2.1.8.14): what a change is
             checked against at Apply.
    Inputs:  route — segments after /v1/; body — its body; v — vars.
    Returns: the stored entry, or None for an app not there (an add).
    Fails:   never.
    Feeds:   agent/pending_thing.thing_state."""
    name = (route[1] if len(route) > 1 else str(body.get("name") or "")).lower()
    for a in v.get("proxied_apps") or []:
        if isinstance(a, dict) and str(a.get("name") or "").lower() == name:
            return a
    return None


def apps_key(route, body):
    """Purpose: which app a held change changes, as a key.
    Inputs:  route — segments after /v1/; body — its body.
    Returns: ("apps", name).
    Fails:   never.
    Feeds:   agent/pending_thing.thing_key."""
    return "apps", (route[1] if len(route) > 1 else str(body.get("name") or "")).lower()


def apps_finish(routes):
    """Purpose: what the page's changes need once all are done: the apps' Apply (proxy/apply_apps), nginx alone,
             tested, reloaded and probed, the last good set back on a failure (1.8.10.10, 1.8.10.11).
    Inputs:  routes — the routes being applied.
    Returns: (what, fn(actor)); fn returns its row's note ("" or the certificates fabric could not revoke, the
             sign-in gate's client Keycloak did not delete).
    Fails:   never (fn raises ValidationError when the Apply does not finish, saying which app and why).
    Feeds:   agent/post_pending._finish."""
    def apply(actor):
        from fabriclib.proxy.apply_apps import apply_apps
        done = apply_apps(actor, source="web")
        notes = [f"warning: {n}'s old certificate: {why}" for n, why in sorted(done["cert_errors"].items())]
        notes += [f"warning: {w}" for w in [(done.get("gate") or {}).get("warning")] if w]
        return "; ".join(notes)
    return "Put the apps in front of nginx (tested, reloaded, checked; nothing else restarts)", apply


def apps_check(v, owner, route, body, admin=None):
    """Purpose: a Proxied apps change checked when it is held, as its Apply would run it: the settings with it
             (normalize_proxied_apps), a custom section changed only by a Domain Admin (1.8.10.12), and a remove
             of an app that is there.
    Inputs:  v — vars; owner — the person holding it; route, body — the change; admin — is_domain_admin (tests).
    Returns: None.
    Fails:   ValidationError (NotFound for an app not there): what agent/post_apps would refuse.
    Feeds:   agent/post_pending (PENDING's check)."""
    if apps_page_of(route) is None:
        return None
    if route[2:] == ["delete"]:
        if apps_state(route, body, v) is None:
            raise NotFound(f"no proxied app named {route[1]}")
        return None
    check_app_change(v, owner, route, body, admin)
    return None
