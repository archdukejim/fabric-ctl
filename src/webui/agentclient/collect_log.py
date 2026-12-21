from webui.agentclient.connection import call_agent


def collect_log():
    """Purpose: Start a read of the resolver's log into the query log now, in the background (manual
             1.12.3.NEW-read-on-demand). Agent route: POST /v1/dns-filter/collect (dns:filter or dns:querylog).
    Inputs:  none.
    Returns: {"collecting": True, "as_of": when the log was last read before this (epoch seconds) or None}.
    Fails:   the call_agent exceptions: AgentError, ValidationError (400: the query log is off, the read could not
             start, neither permission), AuthError (401), PermissionDenied (403).
    Feeds:   src/webui/routes/dns_filter_page (a view), src/webui/routes/dns_filter_post (Read the log now)."""
    return call_agent("POST", "/v1/dns-filter/collect", {}, timeout=60)
