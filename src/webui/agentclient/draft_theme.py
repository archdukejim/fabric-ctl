from webui.agentclient.connection import call_agent


def draft_theme(theme, change):
    """Purpose: A theme with a person's changes and everything that follows them, worked out and not saved (manual
             1.8.6.NEW-modern-look). Agent route: POST /v1/themes/draft (any signed-in person).
    Inputs:  theme — the theme changed; change — {"palette": a palette to start again from} or {"mode", "colours",
             "follow", "fix", "name"} (fabriclib.theme.change_theme).
    Returns: {"theme", "checks": contrast checks by mode}.
    Fails:   ValidationError naming what is wrong; the other call_agent exceptions.
    Feeds:   src/webui/routes/theme_post."""
    return call_agent("POST", "/v1/themes/draft", {"theme": theme, **change})
