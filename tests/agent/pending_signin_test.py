#!/usr/bin/env python3
"""The sign-in suffixes as a held change of the console's (manual 1.6.3.21, 1.8.6.5): its page, its sentence, the
thing it is checked against, its permission, the body the agent's route takes, and the apply that follows it. Pure:
the unit that saves the settings is stood in for (its own test is tests/samba/signin_suffix_command_test.py; the
route against a real DC is in tests/samba/domain.py).

    python3 tests/agent/pending_signin_test.py
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "src"))
import agent.post_domain as m_domain  # noqa: E402
from agent.pending_signin import signin_suffix_change, signin_suffixes_set  # noqa: E402
from agent.pending_thing import describe_change, pending_page_of, thing_key  # noqa: E402
from agent.post_pending import _finish  # noqa: E402
from fabriclib.common.errors import ValidationError  # noqa: E402
from fabriclib.rbac.required_permission import required_permission  # noqa: E402
from fabriclib.samba.next_signin_suffixes import next_signin_suffixes  # noqa: E402

FAILED = 0
ROUTE = ["domain", "signin-suffix"]


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {str(detail)[:400]}"))


def refusal(fn, *args):
    try:
        fn(*args)
    except ValidationError as e:
        return str(e)
    return ""


check("positive: the change is held on Policies, with the password policy", pending_page_of(ROUTE) == "policies")
check("positive: two changes of one apply share one thing (the second is not refused for the first)",
      thing_key(ROUTE, {"action": "set", "suffix": "a.test"})
      == thing_key(ROUTE, {"action": "add", "suffix": "b.test"}))
check("positive: each action in a sentence",
      [describe_change(ROUTE, {"action": a, "suffix": "People.Test"}) for a in ("set", "add", "remove", "clear")]
      == ["Set the sign-in suffix to people.test", "Also accept the sign-in suffix people.test",
          "Remove the sign-in suffix people.test", "Clear the sign-in suffixes"])
check("negative: an action that is none of the four still reads as a change (it is refused at Apply)",
      signin_suffix_change({"action": "rename"}) == "Change the sign-in suffixes")
check("positive: the thing a change is checked against is the settings' two values",
      signin_suffixes_set({"ad_signin_suffix": "people.test", "ad_signin_suffixes_extra": ["old.test"]})
      == {"suffix": "people.test", "extras": ["old.test"]})
check("negative: nothing set, or extras that are no list: none",
      signin_suffixes_set({}) == {"suffix": "", "extras": []}
      and signin_suffixes_set({"ad_signin_suffixes_extra": "old.test"})["extras"] == [])
check("positive: the route needs domain:admin", required_permission("POST", ROUTE) == "domain:admin",
      required_permission("POST", ROUTE))
check("positive: Policies' Apply writes the domain when a sign-in suffix is among its changes",
      _finish("policies", [("domain", "signin-suffix")]) is not None
      and _finish("policies", [("sudo",)]) is None)

# the route: the body's shape checked, then the command's own unit as the web
calls = []
real = m_domain.change_signin_suffix
m_domain.change_signin_suffix = lambda actor, action, suffix="", caller=None, source="cli": (
    calls.append((actor, action, suffix, caller, source)), {"suffix": suffix, "extras": [], "changed": True})[1]
try:
    done = m_domain.post_domain(ROUTE, "alice", {"action": "set", "suffix": "people.test", "actor": "alice"},
                                "alice", {"domain:admin"})
    check("positive: POST /v1/domain/signin-suffix reaches the command's unit as the signed-in person, from the web",
          calls == [("alice", "set", "people.test", "alice", "web")] and done["suffix"] == "people.test", calls)
    done = m_domain.post_domain(ROUTE, "alice", {"action": "clear"}, "alice", {"domain:admin"})
    check("positive: clear needs no suffix", calls[-1][1:3] == ("clear", ""), calls[-1])
    for body, why in (({"action": "set", "suffix": ["a.test"]}, "a suffix that is not text"),
                      ({"action": 1, "suffix": "a.test"}, "an action that is not text"),
                      ({"action": "set", "suffix": "a.test", "extras": []}, "a key it does not take"),
                      ({"action": "rename", "suffix": "a.test"}, "an action that is none of the four")):
        seen = len(calls)
        said = refusal(m_domain.post_domain, ROUTE, "alice", body, "alice", {"domain:admin"})
        check(f"negative: {why} is refused before the unit is reached", ("action (set, add, remove or clear)" in said
              or "is not one of set, add, remove, clear" in said) and len(calls) == seen, said)
finally:
    m_domain.change_signin_suffix = real

# the rule the command, the console and the menu share
check("positive: set replaces the suffix and promotes an extra",
      next_signin_suffixes("set", "Old.Test", "ad.test", "people.test", ["old.test"]) == ("old.test", []))
check("positive: add keeps people's suffix", next_signin_suffixes("add", "b.test", "ad.test", "a.test", [])
      == ("a.test", ["b.test"]))
check("positive: remove takes off people's suffix or an extra; clear takes off all",
      next_signin_suffixes("remove", "a.test", "ad.test", "a.test", ["b.test"]) == ("", ["b.test"])
      and next_signin_suffixes("remove", "b.test", "ad.test", "a.test", ["b.test"]) == ("a.test", [])
      and next_signin_suffixes("clear", "", "ad.test", "a.test", ["b.test"]) == ("", []))
for args, words in ((("rename", "a.test", "ad.test", "", []), "is not one of"),
                    (("set", "nodots", "ad.test", "", []), "two labels"),
                    (("add", "ad.test", "ad.test", "", []), "the AD domain itself"),
                    (("add", "a.test", "ad.test", "a.test", []), "listed already"),
                    (("remove", "c.test", "ad.test", "a.test", []), "is not listed")):
    said = refusal(next_signin_suffixes, *args)
    check(f"negative: {args[0]} {args[1]} refused ({words})", words in said, said)

print(f"\n{'all passed' if not FAILED else f'{FAILED} failed'}")
sys.exit(1 if FAILED else 0)
