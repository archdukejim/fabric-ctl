#!/usr/bin/env python3
"""fabric-agent's decision on a client's call (agent/authorize_client; manual 1.3.3.3.2 to 1.3.3.3.4): the order of
its checks and each refusal's status. The token's verification and the directory's answer are stood in for here (this
file tests the order; they are tests/clients/verify_client_token_test.py's, tests/keycloak/run.py's and
tests/samba/grants.py's with the real ones).
    python3 tests/agent/authorize_client_test.py
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))
import agent.authorize_client as mod  # noqa: E402
from fabriclib.clients.call_limit import CallLimit  # noqa: E402
from fabriclib.common.errors import ValidationError  # noqa: E402

FAILED = 0
ASKED = []          # the clients the directory was asked about


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {str(detail)[:400]}"))


def verify(v, token):
    if not token.startswith("ok:"):
        raise ValidationError("token refused: bad token signature" if token else "no token")
    _, name, perms = token.split(":", 2)
    return name, set(filter(None, perms.split(",")))


def known(v, name):
    ASKED.append(name)
    if name == "nodc":
        raise ValidationError("the domain controller is not running")
    return name != "gone"


mod.load_vars = lambda: {}
mod.verify_client_token = verify
mod.client_known = known
mod.LIMIT = CallLimit(per_minute=5)

check("allowed: a marked route, its permission held, the client in the directory; the actor is client:<name>",
      mod.authorize_client("GET", ["networks", "lan"], "ok:pxe:dhcp:read") == (None, "client:pxe", {"dhcp:read"}))
check("allowed: GET /v1/version needs no permission, only a client",
      mod.authorize_client("GET", ["version"], "ok:pxe:")[0] is None)
for token, words in (("", "no token"), ("junk", "bad token signature")):
    refusal, actor, perms = mod.authorize_client("GET", ["version"], token)
    check(f"refused 401, no actor named: {words}", refusal == (401, refusal[1]) and words in refusal[1]
          and actor is None and perms == set(), refusal)
before = len(ASKED)
for method, route in (("GET", ["zones"]), ("POST", ["apply"]), ("POST", ["networks", "lan", "block"]),
                      ("GET", ["nothing", "here"]), ("PUT", ["networks"])):
    refusal, actor, _ = mod.authorize_client(method, route, "ok:a:dhcp:read,dhcp:write,dns:read,dns:write")
    check(f"refused 403: {method} /v1/{'/'.join(route)} is not open to clients, whatever its token holds",
          refusal == (403, mod.NOT_OPEN) and actor == "client:a", refusal)
check("...and the directory was not asked for a call refused before it", len(ASKED) == before)
check("refused 403, the permission named: a marked route without it",
      mod.authorize_client("POST", ["networks", "lan", "subnets"], "ok:b:dhcp:read")[0]
      == (403, "you need the permission dhcp:write"))
check("refused 401: a client the directory no longer has, though its token is still good",
      mod.authorize_client("GET", ["networks"], "ok:gone:dhcp:read")[0][0] == 401
      and "not one of this domain's" in mod.authorize_client("GET", ["networks"], "ok:gone:dhcp:read")[0][1])
refusal = mod.authorize_client("GET", ["networks"], "ok:nodc:dhcp:read")[0]
check("refused 503, said: the directory cannot be asked (fail closed)",
      refusal[0] == 503 and "the domain controller is not running" in refusal[1], refusal)
mod.LIMIT = CallLimit(per_minute=3)
seen = [mod.authorize_client("GET", ["zones"], "ok:flood:")[0][0] for _ in range(5)]
check("the limit counts every call of a verified client, refused ones too: 429 after it",
      seen == [403, 403, 403, 429, 429], seen)
check("...a call whose token is refused counts against no client",
      [mod.authorize_client("GET", ["version"], "junk")[0][0] for _ in range(6)] == [401] * 6
      and mod.authorize_client("GET", ["version"], "ok:calm:")[0] is None)
check("the address in the audit line: an IPv4 or IPv6 address as passed; anything else is unknown",
      [mod.call_address({mod.ADDRESS_HEADER: a}) for a in ("192.168.7.77", "fd00::7", "", "x y", "a" * 60,
                                                         "1.2.3.4 | Action: X")]
      == ["192.168.7.77", "fd00::7", "unknown", "unknown", "unknown", "unknown"] and mod.call_address({}) == "unknown")
print(f"\n{'FAILED' if FAILED else 'all passed'} ({FAILED} failures)")
sys.exit(1 if FAILED else 0)
