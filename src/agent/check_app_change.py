from fabriclib.backup.is_domain_admin import is_domain_admin
from fabriclib.common.errors import NotFound, ValidationError
from fabriclib.proxy.normalize_proxied_apps import normalize_proxied_apps

ONLY = "a custom nginx section is written or changed only by the domain's Domain Admins (manual 1.8.10.12)"


def check_app_change(v, caller, route, body, admin=None):
    """Purpose: a proxied app's add or change as the console sends it, checked before it is held and again when it
             runs (manual 1.8.10.10 step 1, 1.8.10.12): the settings with it, and its custom section written or
             changed only by a Domain Admin (checked in the DC, as backups are, 1.3.7.12).
    Inputs:  v — vars; caller — the signed-in person (None: a root peer, past the Domain Admins check); route —
             ["apps"] (add) or ["apps", <name>] (change: the body's fields over the stored ones, so {"enabled": false}
             turns it off); body — the app's settings (its "actor", the request's, left out); admin —
             is_domain_admin (tests).
    Returns: the entry to save (the stored one with the change, for a change).
    Fails:   NotFound: the app to change is not there. ValidationError: the body not an object; a custom section
             written or changed by someone who is not a Domain Admin; normalize_proxied_apps' refusals.
    Feeds:   agent/post_apps, agent/pending_apps.apps_check."""
    if not isinstance(body, dict):
        raise ValidationError("an app's settings")
    body = {k: val for k, val in body.items() if k != "actor"}     # the request's (handler.actor), not the app's
    apps = [a for a in v.get("proxied_apps") or [] if isinstance(a, dict)]
    names = [str(a.get("name") or "").lower() for a in apps]
    if len(route) == 1:
        old, app = None, dict(body)
    else:
        if route[1].lower() not in names:
            raise NotFound(f"no proxied app named {route[1]}")
        old = apps[names.index(route[1].lower())]
        app = {**old, **body}
    if str(app.get("custom") or "").strip() != str((old or {}).get("custom") or "").strip() and caller is not None:
        if not (admin or is_domain_admin)(v, caller):
            raise ValidationError(ONLY)
    trial = [app if old is not None and a is old else a for a in apps] + ([app] if old is None else [])
    normalize_proxied_apps({**v, "proxied_apps": trial})
    return app
