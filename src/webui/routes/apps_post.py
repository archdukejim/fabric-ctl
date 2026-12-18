import time
import urllib.parse

from webui import agentclient as actions
from webui.constants import STEP_UP
from webui.routes.held import held, q

OFF = ("", "false", "off", "no", "0")


def _app(form):
    """Purpose: an app's settings from the Add or Edit form (manual 1.8.10.5): a box not ticked is off.
    Inputs:  form — the posted fields.
    Returns: the body fabric-agent takes (POST /v1/apps, /v1/apps/<name>).
    Fails:   never (fabric-agent checks every value).
    Feeds:   apps_post."""
    return {"name": form.get("name", "").strip(),
            "upstream": {"host": form.get("host", "").strip(), "port": form.get("port", "").strip(),
                         "scheme": form.get("scheme", "http")},
            "sign_in": form.get("sign_in", "") not in OFF, "websockets": form.get("websockets", "") not in OFF,
            "sign_in_groups": [g.strip() for g in form.get("groups", "").split(",") if g.strip()],
            "max_body": form.get("max_body", "").strip() or "16m",
            "rate": {"per_second": form.get("rate", "").strip() or "10",
                     "burst": form.get("burst", "").strip() or "50"},
            "custom": form.get("custom", "").replace("\r\n", "\n")}


def _stored():
    """Purpose: the apps as fabric-agent holds them now: whether an app is there (a refusal goes back to the list when
             it is not, its own page being 404) and whether it requires sign-in (the form's word is not taken for it).
    Inputs:  none.
    Returns: {name: the app's row}, or None when they cannot be read.
    Fails:   AuthError propagates.
    Feeds:   apps_post."""
    try:
        return {a["name"]: a for a in actions.apps_overview()["apps"]}
    except (actions.AgentError, actions.ValidationError, actions.PermissionDenied):
        return None


def apps_post(h, sess, parts, form):
    """Purpose: the Proxied apps page's forms (manual 1.8.10.12, 4.8.10): /apps/_new (Add), /apps/<name> (Edit),
             /apps/<name>/enable, /disable and /delete; each held for the page's Apply. Turning an app's sign-in off
             asks for a sign-in from the last 5 minutes, as setup's Apply does (1.8.2).
    Inputs:  h — the request handler (back, redirect, deny); sess — the session (auth_at); parts — the path's
             segments after /apps/; form — the posted fields.
    Returns: 303 back to the page with "Waiting for Apply: …" or the refusal (to the list for an app not there); a
             redirect to sign in again.
    Fails:   404 for another path; AgentError, PermissionDenied and AuthError propagate.
    Feeds:   post_action."""
    if not parts:
        return h.deny(404, "Not found.")
    if parts == ["_new"]:
        return held(h, "/apps", "apps", _app(form))
    name = urllib.parse.unquote(parts[0]).lower()
    stored = _stored()
    back = f"/apps/{q(name)}" if stored is None or name in stored else "/apps"
    if parts[1:] in (["enable"], ["disable"]):
        return held(h, back, f"apps/{q(name)}", {"enabled": parts[1] == "enable"})
    if parts[1:] == ["delete"]:
        return held(h, "/apps", f"apps/{q(name)}/delete")
    if parts[1:]:
        return h.deny(404, "Not found.")
    body = _app(form)
    signs_in = stored is None or bool((stored.get(name) or {}).get("sign_in"))   # unread: the sign-in is asked
    if not body["sign_in"] and time.time() - sess.get("auth_at", 0) > STEP_UP and signs_in:
        return h.redirect("/login?next=" + urllib.parse.quote(f"{back}?signed_in=1", safe=""))   # lowering (1.8.2)
    return held(h, back, f"apps/{q(name)}", body)
