from webui.agentclient.connection import call_agent


def list_links():
    """Purpose: The zones another DNS server answers (manual 1.4.1.14). Agent route: GET /v1/zone-links (dns:read).
    Inputs:  none.
    Returns: list of {"zone", "addresses", "port", "parent", "note"} (fabriclib's list_links).
    Fails:   the call_agent exceptions: AgentError (down/timeout/other status), ValidationError (400), AuthError (401),
             PermissionDenied (403).
    Feeds:   src/webui/routes/bind9_page (view "links").
    """
    return call_agent("GET", "/v1/zone-links")
