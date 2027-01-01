from webui.agentclient.connection import call_agent


def shown_theme():
    """Purpose: The theme the signed-in person's console is drawn in: theirs, else the site's (manual 1.8.6.16).
             Agent route: GET /v1/themes/shown (any signed-in person).
    Inputs:  none.
    Returns: {"version": "" for the colours app.css has, else the theme's hash, "theme", "icon": the tab's icon, SVG}.
    Fails:   the call_agent exceptions.
    Feeds:   src/webui/session/page_context, src/webui/routes/theme_files."""
    return call_agent("GET", "/v1/themes/shown")
