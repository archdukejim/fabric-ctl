#!/usr/bin/env python3
"""The door of the API for other products (webui/routes/api_call; manual 1.3.3.3.2): what is passed to fabric-agent
and what is answered without asking it. fabric-agent is stood in for here; the door in the real web control in front
of the real fabric-agent is tests/webui/test_container.py's.
    python3 tests/webui/api_call_test.py
"""
import io
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))
import webui.routes.api_call as mod  # noqa: E402
from webui.agentclient.errors import AgentError  # noqa: E402

FAILED = 0
PASSED = []         # what reached fabric-agent


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {str(detail)[:400]}"))


class Handler:
    def __init__(self, headers=None, body=b""):
        self.headers = {"Content-Length": str(len(body)), **(headers or {})}
        self.rfile = io.BytesIO(body)
        self.sent = None
        self.close_connection = False

    def send(self, status, body, content_type):
        self.sent = (status, json.loads(body), content_type)


def forward(method, path, body, token, address):
    PASSED.append((method, path, body, token, address))
    if "down" in path:
        raise AgentError("fabric-agent unavailable")
    return (403, b'{"error": "you need the permission dhcp:read"}') if "refused" in path else (200, b'{"ok": true}')


mod.forward_call = forward
BEARER = {"Authorization": "Bearer tok.en.x", "X-Real-IP": "192.168.7.77", "Cookie": "__Host-webui=abc"}


def call(method, path, headers=BEARER, body=b"", cert=True):
    h = Handler(headers, body)
    mod.api_call(h, method, path, cert)
    return h


h = call("GET", "/api/v1/networks/lan")
check("a call is passed on as /v1/…, with the client's token and the address it came from; the answer comes back as "
      "it is, as JSON", h.sent == (200, {"ok": True}, "application/json")
      and PASSED[-1] == ("GET", "/v1/networks/lan", None, "tok.en.x", "192.168.7.77"), (h.sent, PASSED[-1:]))
h = call("POST", "/api/v1/networks/lan/subnets", body=b'{"cidr": "10.9.0.0/24"}')
check("a POST's body is passed on as it came", PASSED[-1][2] == b'{"cidr": "10.9.0.0/24"}' and h.sent[0] == 200)
h = call("GET", "/api/v1/ipam/options/lan/10.9.0.0%2F24")
check("a quoted segment stays quoted on the way", PASSED[-1][1] == "/v1/ipam/options/lan/10.9.0.0%2F24")
h = call("GET", "/api/v1/refused")
check("fabric-agent's refusal is the answer, status and words", h.sent[:2] == (403, {
    "error": "you need the permission dhcp:read"}))
n = len(PASSED)
for path in ("/api/v2/networks", "/api/v1", "/api/v1/", "/api/", "/api/v1/../v1/people", "/api/v1/./networks",
             "/api/v1/networks//lan", "/api/v1/net works", "/api/v1/x?y", "/api/v1/a/../../login"):
    h = call("GET", path)
    check(f"refused 404, not passed on: {path}", h.sent[:2] == (404, {"error": "not found"}), h.sent)
for headers, words in (({}, "no token"), ({"Authorization": "Basic abc"}, "no token"),
                       ({"Authorization": "Bearer "}, "no token"), ({"Cookie": "__Host-webui=abc"}, "no token")):
    h = call("GET", "/api/v1/version", headers)
    check(f"refused 401, not passed on: {headers or 'no header'} (a session's cookie is never a token)",
          h.sent[0] == 401 and words in h.sent[1]["error"], h.sent)
h = call("GET", "/api/v1/version", cert=False)
check("refused 403, not passed on: without the client certificate a console that requires one asks of everyone",
      h.sent[0] == 403 and "client certificate" in h.sent[1]["error"], h.sent)
h = call("POST", "/api/v1/networks/lan/subnets", {**BEARER, "Content-Length": str(64 * 1024 + 1)}, b"x" * 70000)
check("refused 400, not passed on: a body over 64 KiB; the connection is closed after it",
      h.sent[:2] == (400, {"error": "request too large"}) and h.close_connection, h.sent)
h = call("POST", "/api/v1/networks/lan/subnets", {**BEARER, "Content-Length": "many"})
check("refused 400: a length that is not a number", h.sent[0] == 400, h.sent)
check("...and none of those reached fabric-agent", len(PASSED) == n, PASSED[n:])
h = call("GET", "/api/v1/down")
check("fabric-agent not answering: 503 in JSON, nothing of why shown",
      h.sent[:2] == (503, {"error": "fabric-agent is unavailable"}), h.sent)
print(f"\n{'FAILED' if FAILED else 'all passed'} ({FAILED} failures)")
sys.exit(1 if FAILED else 0)
