import json
import re
import traceback

from webui.agentclient.errors import AgentError
from webui.agentclient.forward_call import forward_call

PREFIX = "/api"                     # the door: /api/v1/<route> is fabric-agent's /v1/<route> (manual 1.3.3.3.2)
MAX_BODY = 64 * 1024                # as the console and fabric-agent hold everyone to
MAX_DRAIN = 1024 * 1024             # a larger body is read this far and dropped, so its refusal arrives
PATH_RE = re.compile(r"^/v1/[A-Za-z0-9._~%@:+,=-]+(/[A-Za-z0-9._~%@:+,=-]+)*$")
NO_CERT = "a client certificate issued by this fabric's certificate authority is required"


def _answer(handler, status, body):
    """Purpose: send a JSON answer of the API.
    Inputs:  handler — the request's Handler; status — int; body — bytes of JSON, or a dict to make them from.
    Returns: None; the answer is sent with the console's security headers.
    Fails:   OSError when the connection has closed.
    Feeds:   api_call."""
    handler.send(status, body if isinstance(body, bytes) else json.dumps(body).encode(), "application/json")


def api_call(handler, method, path, has_cert):
    """Purpose: the API for other products (manual 1.3.3.3.2): a call to /api/v1/<route> with a product's client's
             bearer token, passed to fabric-agent, which verifies the token and decides everything; its answer
             returned as it is. No session, no cookie and no form is read here, so a signed-in person's session is
             never used for it and a client's token never opens a page.
    Inputs:  handler — the request's Handler (headers, rfile); method — "GET" or "POST"; path — the request's path,
             starting with /api/; has_cert — whether the console's client-certificate gate is passed (always True
             where the console asks for none).
    Returns: None; the answer is sent: fabric-agent's status and JSON, or 403 without the certificate the console
             requires, 404 for a path that is not /api/v1/… (a `.` or `..` segment included), 400 for a body over
             64 KiB, 401
             without a bearer token, 503 when fabric-agent does not answer.
    Fails:   never raises but OSError when the connection has closed.
    Feeds:   webui/handler.Handler.handle_request."""
    try:
        if not has_cert:
            return _answer(handler, 403, {"error": NO_CERT})
        inner = path[len(PREFIX):]
        if not PATH_RE.match(inner) or {".", ".."} & set(inner.split("/")):
            return _answer(handler, 404, {"error": "not found"})
        try:
            length = int(handler.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_BODY:
            handler.close_connection = True         # read and dropped: a socket closed on unread bytes is reset
            if 0 < length <= MAX_DRAIN:
                handler.rfile.read(length)
            return _answer(handler, 400, {"error": "request too large"})
        body = handler.rfile.read(length) if length else None
        auth = handler.headers.get("Authorization", "")
        if not auth.startswith("Bearer ") or not auth[7:].strip():
            return _answer(handler, 401, {"error": "no token: send the client's token as Authorization: Bearer"})
        status, answer = forward_call(method, inner, body, auth[7:].strip(), handler.headers.get("X-Real-IP", ""))
        return _answer(handler, status, answer or b"null")
    except AgentError:
        traceback.print_exc()
        return _answer(handler, 503, {"error": "fabric-agent is unavailable"})
