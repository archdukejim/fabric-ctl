import hashlib
import json

from webui import agentclient as actions
from webui import views

MODES = ("light", "dark")


def theme_page(h, sess, ctx, query):
    """Purpose: The Theme page (manual 1.8.6.16), /theme: a person's own theme, and the site's.
    Inputs:  h — the request handler; sess — the session (theme_drafts: {"mine"|"site": {"theme", "checks"}}, changes
             previewed and not saved); ctx — page context; query — for ("site", else the person's own), mode
             ("light" or "dark", else light).
    Returns: the page.
    Fails:   agent errors propagate to handle_request.
    Feeds:   get_page."""
    whose = "site" if query.get("for") == "site" else "mine"
    mode = query.get("mode") if query.get("mode") in MODES else "light"
    themes = actions.read_themes()
    saved = themes["mine"] or themes["site"] if whose == "mine" else themes["site"]
    draft = (sess.get("theme_drafts") or {}).get(whose)
    shown = draft["theme"] if draft else saved
    checks = draft["checks"] if draft else themes["checks"]["mine" if whose == "mine" and themes["mine"] else "site"]
    version = hashlib.sha256(json.dumps(shown, sort_keys=True).encode()).hexdigest()[:12]
    ctx = {**ctx, "colours": f"/theme/colours.css?for={whose}&mode={mode}&draft=1&v={version}"}
    return h.send(200, views.theme(ctx, whose, mode, shown, checks, themes["palettes"],
                                   may_save=whose == "mine" or themes["may_site"], changed=bool(draft),
                                   own=bool(themes["mine"]), problem=themes.get("problem") or ""))
