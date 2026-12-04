import urllib.parse

from webui import agentclient as actions
from webui import views


def apps_page(h, ctx, path):
    """Purpose: Web server · Proxied apps (manual 1.8.10.12, 4.8.10): /apps (the list and Add an app) or /apps/<name>
             (one app: its state, Edit, its custom section beside the file nginx gets, Enable or Disable, Remove).
    Inputs:  h — the request handler (send, deny); ctx — page context; path — the request's path.
    Returns: the page sent; apps fabric-agent cannot read are said on the page.
    Fails:   404 for an app that is not there or a longer path; PermissionDenied and AuthError propagate.
    Feeds:   get_page."""
    rest = path[len("/apps"):].strip("/")
    if "/" in rest:
        return h.deny(404, "Not found.")
    name = urllib.parse.unquote(rest).lower()
    try:
        data = actions.apps_overview()
    except (actions.AgentError, actions.ValidationError) as exc:
        return h.send(200, views.apps(ctx, "list", unavailable=str(exc)))
    if not name:
        return h.send(200, views.apps(ctx, "list", data=data))
    app = next((a for a in data["apps"] if a["name"] == name), None)
    if app is None:
        return h.deny(404, "No proxied app has that name.")
    return h.send(200, views.apps(ctx, "app", data=data, app=app))
