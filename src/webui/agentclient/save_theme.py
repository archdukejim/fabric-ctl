from webui.agentclient.connection import call_agent


def save_theme(whose, theme):
    """Purpose: Keep a theme (manual 1.8.6.NEW-modern-look). Agent route: POST /v1/themes/save (a person's own; the
             site's for the Directory Administrators, checked by the agent).
    Inputs:  whose — "mine" or "site"; theme — the theme; None: the person uses the site's again.
    Returns: {"failing": how many contrast pairs fail, in both modes}.
    Fails:   ValidationError, PermissionDenied (the site's, without the right); the other call_agent exceptions.
    Feeds:   src/webui/routes/theme_post."""
    return call_agent("POST", "/v1/themes/save", {"for": whose, "theme": theme})
