import hashlib
import json

from webui import agentclient as actions
from webui import views

MODES = ("light", "dark")


def theme_page(h, sess, ctx, path, query):
    """Purpose: The Theme page and its stylesheet (manual 1.8.6.NEW-modern-look): /theme, /theme/colours.css. Only in
             the dev preview until themes can be saved (they wait for fabric's own database).
    Inputs:  h — the request handler; sess — the session (theme_drafts: {"mine"|"site": {"theme", "checks"}}, changes
             previewed and not saved); ctx — page context; path; query — for ("site", else the person's own), mode
             ("light" or "dark", else light on the page and the device's in the stylesheet), draft (the stylesheet of
             the draft rather than of what is saved).
    Returns: the page, or the stylesheet; 404 outside the preview.
    Fails:   agent errors propagate to handle_request.
    Feeds:   get_page."""
    if not ctx.get("preview"):
        return h.deny(404, "Not found.")
    whose = "site" if query.get("for") == "site" else "mine"
    mode = query.get("mode") if query.get("mode") in MODES else ""
    themes = actions.read_themes()
    saved = themes["mine"] or themes["site"] if whose == "mine" else themes["site"]
    draft = (sess.get("theme_drafts") or {}).get(whose)
    if path == "/theme/colours.css":
        shown = draft["theme"] if draft and query.get("draft") else saved
        return h.send(200, views.theme_css(shown, mode, themes["palettes"][0]), "text/css; charset=utf-8")
    mode = mode or "light"
    shown = draft["theme"] if draft else saved
    checks = draft["checks"] if draft else themes["checks"]["mine" if whose == "mine" and themes["mine"] else "site"]
    version = hashlib.sha256(json.dumps(shown, sort_keys=True).encode()).hexdigest()[:12]
    ctx = {**ctx, "colours": f"/theme/colours.css?for={whose}&mode={mode}&draft=1&v={version}"}
    return h.send(200, views.theme(ctx, whose, mode, shown, checks, themes["palettes"],
                                   may_save=whose == "mine" or themes["may_site"], changed=bool(draft),
                                   own=bool(themes["mine"])))
