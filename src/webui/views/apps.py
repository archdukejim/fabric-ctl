from webui.views.constants import BACKUPS
from webui.views.render_page import render_page


def apps(ctx, view, data=None, app=None, unavailable=""):
    """Purpose: Web server · Proxied apps (manual 1.8.10.12, 4.8.10): the list with Add an app, or one app's page; every
             change held for the page's Apply (1.8.6.5).
    Inputs:  ctx — page context; view — "list" or "app"; data — apps_overview(); app — the app shown (its row);
             unavailable — why the apps could not be read.
    Returns: HTML str, in the navigation's Proxied apps page.
    Fails:   Jinja2 errors propagate.
    Feeds:   src/webui/routes/apps_page; devserver.
    Notes:   the custom section's field is open only to a Domain Admin (1.8.10.12): the sign-in's own check
             (BACKUPS, the console's mark for it); fabric-agent checks it again in the DC."""
    return render_page("apps", ctx=ctx, page="/apps", view=view,
                       data=data or {"apps": [], "running": "", "why": "", "apply": {}, "domain": "", "network": ""},
                       app=app, unavailable=unavailable, domain_admin=BACKUPS in ctx.get("perms", ()))
