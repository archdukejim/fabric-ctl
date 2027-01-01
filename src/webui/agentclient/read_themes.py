from webui.agentclient.connection import call_agent


def read_themes():
    """Purpose: The themes the signed-in person may use (manual 1.8.6.NEW-modern-look).
             Agent route: GET /v1/themes (any signed-in person).
    Inputs:  none.
    Returns: {"mine": the person's theme, None when they use the site's; "site": the site's; "may_site": whether they
             may save the site's; "palettes": [fabric's palettes, each a theme]; "checks": {"mine", "site": contrast
             checks by mode}}.
    Fails:   the call_agent exceptions: AgentError, ValidationError (400), AuthError (401), PermissionDenied (403).
    Feeds:   src/webui/routes/theme_page, src/webui/routes/theme_post."""
    return call_agent("GET", "/v1/themes")
