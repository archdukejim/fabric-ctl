from agent.check_app_change import check_app_change
from agent.route_not_found import RouteNotFound
from fabriclib.common.load_vars import load_vars
from fabriclib.proxy.remove_app import remove_app
from fabriclib.proxy.save_app import save_app


def post_apps(route, actor, data, caller, load=load_vars):
    """Purpose: the Proxied apps page's changes, as they run (held, then at its Apply, manual 1.8.10.12): POST /v1/apps
             (add), /v1/apps/<name> (change: the fields given over the stored ones), /v1/apps/<name>/delete.
             Only routes to fabriclib/proxy; the page's finish puts them in front of nginx (agent/pending_apps).
    Inputs:  route — ["apps", ...]; actor — the audit's name; data — the JSON body; caller — the signed-in person
             (None: a root peer); load — load_vars (tests).
    Returns: the app as stored (add, change) or removed (delete).
    Fails:   ValidationError (-> 400) from check_app_change and save_app (a custom section by someone not a Domain
             Admin, the settings' refusals, an admin's own record of the name); NotFound (-> 404) for an app not
             there; RouteNotFound for another route.
    Feeds:   agent/post_route (POST /v1/apps...)."""
    if route[2:] == ["delete"] and len(route) == 3:
        return remove_app(actor, route[1], source="web")
    if len(route) not in (1, 2):
        raise RouteNotFound()
    app = check_app_change(load(), caller, route, data)
    return save_app(actor, app, old_name=route[1] if len(route) == 2 else None, source="web")
