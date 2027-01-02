from webui.agentclient.connection import call_agent


def job_runs():
    """Purpose: when fabric's scheduled jobs last ran, for the Overview (manual 1.8.9.NEW-job-runs).
             Agent route: GET /v1/job-runs (status:read).
    Inputs:  none.
    Returns: {"jobs": [{"name", "what", "at", "result"}], "error"}.
    Fails:   the call_agent exceptions: AgentError (down/timeout/other status), ValidationError (400), AuthError (401),
             PermissionDenied (403).
    Feeds:   src/webui/routes/get_page for "/" (views.overview)."""
    return call_agent("GET", "/v1/job-runs")
