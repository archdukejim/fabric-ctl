from webui.agentclient.connection import call_agent


def apps_overview():
    """Purpose: the Proxied apps page's read: each app's settings, state and nginx file, what nginx runs, the last
             Apply.
             Agent route: GET /v1/apps (proxy:read).
    Inputs:  none.
    Returns: {"apps": [...], "running", "why", "apply", "domain", "network"} (fabriclib/proxy/apps_overview).
    Fails:   the call_agent exceptions: AgentError, ValidationError (400), AuthError (401), PermissionDenied (403).
    Feeds:   src/webui/routes/apps_page."""
    return call_agent("GET", "/v1/apps")
