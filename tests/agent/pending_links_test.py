"""A linked zone's change held for DNS' Apply (manual 1.4.1.14, 1.8.6.5): its page, its sentence, the thing it changes and
its old values; a refused one refused when it is held; and what DNS' Apply says it reloads. Pure: the settings given,
nothing run (the zones suite runs the routes).
    python3 tests/agent/pending_links_test.py"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "src"))
import agent.pending_thing as pt  # noqa: E402
import agent.post_pending as pp  # noqa: E402
from agent.links_check import links_check  # noqa: E402
from fabriclib.common.errors import ValidationError  # noqa: E402
from fabriclib.rbac.required_permission import required_permission  # noqa: E402

PASS = FAIL = 0


def check(name, ok, detail=""):
    global PASS, FAIL
    PASS, FAIL = PASS + bool(ok), FAIL + (not ok)
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  -> {str(detail)[:600]}"))


def why(*args):
    try:
        return f"not refused: {links_check(*args)}"
    except ValidationError as exc:
        return str(exc)


V = {"domain": "home.lan", "dns": {"dynamic_zone_var": {}}, "fabric_subnet": "10.255.0.0/24",
     "linked_zones": [{"zone": "lab.home.lan", "addresses": ["192.168.77.9", "192.168.77.10"], "port": 53}]}
ADD, DROP = ["zone-links"], ["zone-links", "lab.home.lan", "delete"]
BODY = {"zone": "New.home.lan.", "addresses": "192.168.77.9", "port": ""}
EDIT = {"zone": "lab.home.lan", "addresses": "192.168.77.9", "port": "5353", "edit": True}

# covers: agent:get.zone-links +
# covers: agent:get.zone-links -
check("permissions: the links are read with dns:read and changed with dns:write",
      required_permission("GET", ADD) == "dns:read" and required_permission("POST", ADD) == "dns:write"
      and required_permission("POST", DROP) == "dns:write")
check("held on DNS' page", pt.pending_page_of(ADD) == pt.pending_page_of(DROP) == "zones")
check("each said in a sentence", [pt.describe_change(r, b) for r, b in ((ADD, BODY), (ADD, EDIT), (DROP, {}))] ==
      ["Link zone New.home.lan. to 192.168.77.9", "Change the linked zone lab.home.lan to 192.168.77.9 port 5353",
       "Remove the linked zone lab.home.lan"], [pt.describe_change(r, b) for r, b in ((ADD, BODY), (ADD, EDIT), (DROP, {}))])
pt_state = [pt.thing_state(r, b, V) for r, b in ((ADD, BODY), (ADD, EDIT), (DROP, {}))]
check("the thing it changes: none for a new link, the link as its form shows it for an edit and a removal",
      pt_state[0] is None and pt_state[1] == pt_state[2] ==
      {"zone": "lab.home.lan", "addresses": "192.168.77.9, 192.168.77.10", "port": "53"}, pt_state)
check("two changes of one link are one thing, however its name is typed",
      pt.thing_key(ADD, {"zone": "LAB.home.lan."}) == pt.thing_key(DROP, {}) != pt.thing_key(ADD, BODY))
check("positive: a good link and a good edit may be held", links_check(V, ADD, BODY) is None
      and links_check(V, ADD, EDIT) is None and links_check(V, DROP, {}) is None)
for body, word in (({**BODY, "zone": "home.lan"}, "own domain"), ({**BODY, "addresses": "10.255.0.30"}, "container network"),
                   ({**BODY, "zone": "lab.home.lan"}, "already linked"), ({**BODY, "zone": "shop.example.com"}, "Hide the public"),
                   ({**EDIT, "zone": "ghost.lan"}, "not a linked zone"), ({**BODY, "port": 53}, "must be text")):
    check(f"negative: {body['zone']} refused when held: {word}", word in why(V, ADD, body), why(V, ADD, body))
check("...and a public name hidden on purpose is held", links_check(V, ADD, {**BODY, "zone": "shop.example.com",
                                                                            "hide_public": True}) is None)
check("DNS' Apply says it reloads the filter's resolver too, for a link only",
      "resolver" in pp._finish_dns([ADD])[0] and "resolver" in pp._finish_dns([DROP])[0]
      and "resolver" not in pp._finish_dns([["zones", "home.lan", "records"]])[0])

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
