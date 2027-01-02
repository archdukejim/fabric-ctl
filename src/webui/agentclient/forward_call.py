import json

from webui.agentclient.connection import _UnixConnection
from webui.agentclient.errors import AgentError

API_HEADER = "X-Fabric-Api"         # tells fabric-agent the call came through /api/: a product's client's
ADDRESS_HEADER = "X-Fabric-Addr"    # the address it came from, as the console's server saw it
MAX_ANSWER = 16 * 1024 * 1024       # a route's JSON answer; none a client may call comes near it


def forward_call(method, path, body, token, address, timeout=120):
    """Purpose: pass a product's client's call to fabric-agent as it came (manual 1.3.3.3.2): the client's token in
             place of a person's, the mark that it came through /api/ and the address it came from. The answer is
             returned as fabric-agent gave it, whatever its status: the web control decides nothing about it.
    Inputs:  method — "GET" or "POST"; path — the agent's path ("/v1/…", still quoted as the client sent it); body —
             bytes or None; token — the bearer token ("" when the client sent none); address — str, the caller's
             address; timeout — seconds (a change applies before it answers).
    Returns: (status int, body bytes) — the agent's JSON, not parsed.
    Fails:   AgentError — the socket is missing, refused or timed out, the answer is not JSON, or is larger than
             MAX_ANSWER.
    Feeds:   webui/routes/api_call.
    Notes:   it never sends the thread's session token (connection.set_token): a call through /api/ is never a
             signed-in person's."""
    headers = {"Content-Type": "application/json", API_HEADER: "1", ADDRESS_HEADER: address}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    conn = _UnixConnection(timeout)
    try:
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read(MAX_ANSWER + 1)
        if len(data) > MAX_ANSWER:
            raise ValueError("answer too large")
        json.loads(data or b"null")
    except (OSError, ValueError) as exc:
        raise AgentError(f"fabric-agent unavailable: {exc}") from exc
    finally:
        conn.close()
    return resp.status, data
