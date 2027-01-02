import re

from webui import agentclient as actions
from webui import views

ICON_RE = re.compile(r"[A-Za-z0-9 \n<>=\"/:.,;#{}()@-]+")


def theme_files(h, sess, path, query):
    """Purpose: What a page loads beside itself to be drawn in a theme (manual 1.8.6.16): /theme/colours.css, and
             /theme/icon.svg, the browser tab's icon. Answered before a page's own reads: each page asks for both.
    Inputs:  h — the request handler; sess — the session (theme_drafts); path; query — for ("site" or "mine": the theme
             page's own stylesheet, with mode: "light" or "dark", and draft: its unsaved changes); none: the theme the
             person's console is drawn in.
    Returns: None; 200 with the stylesheet or the icon.
    Fails:   agent errors propagate to handle_request; ValueError when a theme holds anything but colours.
    Feeds:   get_page."""
    if path == "/theme/icon.svg":
        icon = actions.shown_theme()["icon"]
        if not ICON_RE.fullmatch(icon) or "script" in icon.lower():
            raise ValueError("the theme's icon is not fabric's drawing")
        return h.send(200, icon, "image/svg+xml")
    css = "text/css; charset=utf-8"
    if query.get("for") not in ("mine", "site"):
        return h.send(200, views.theme_css(actions.shown_theme()["theme"]), css)
    whose, mode = query["for"], query.get("mode") if query.get("mode") in ("light", "dark") else ""
    themes = actions.read_themes()
    draft = (sess.get("theme_drafts") or {}).get(whose) if query.get("draft") else None
    saved = themes["mine"] or themes["site"] if whose == "mine" else themes["site"]
    return h.send(200, views.theme_css(draft["theme"] if draft else saved, mode, themes["palettes"][0]), css)
