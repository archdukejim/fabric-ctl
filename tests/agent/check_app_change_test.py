#!/usr/bin/env python3
"""A proxied app's add or change as the console sends it (agent/check_app_change; manual 1.8.10.12): the settings with
it checked by fabriclib, a change merged over the stored app, and a custom section written or changed only by a Domain
Admin (asked of the DC: stood in for here; the real check is tests/samba/grants.py); root on the host past it.

    python3 tests/agent/check_app_change_test.py
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))
from agent.check_app_change import check_app_change  # noqa: E402
from fabriclib.common.errors import NotFound, ValidationError  # noqa: E402

FAILED = 0


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {detail}"))


GRAFANA = {"name": "grafana", "upstream": {"host": "grafana", "port": 3000, "scheme": "http"}, "sign_in": True,
           "custom": "location /api/ {\n    proxy_read_timeout 120s;\n}"}
V = {"domain": "lab.example", "hostname": "core", "host_ip": "192.168.7.53", "proxied_apps": [GRAFANA]}
ASKED = []


def admin(yes):
    return lambda v, caller: ASKED.append(caller) or yes


def refused(*args, **kw):
    try:
        check_app_change(*args, **kw)
        return ""
    except ValidationError as exc:
        return f"{type(exc).__name__}: {exc}"


out = check_app_change(V, "dana", ["apps"], {"name": "gitea", "upstream": {"host": "gitea", "port": 3000}},
                       admin=admin(False))
check("an add without a custom section: the body as given, no Domain Admins check", out["name"] == "gitea"
      and not ASKED, ASKED)
out = check_app_change(V, None, ["apps"], {"actor": "sandbox", "name": "x", "upstream": {"host": "x", "port": 80}})
check("a root peer's body carries its actor: the request's field, not one of the app's (never an unknown setting)",
      "actor" not in out and out["name"] == "x", out)
out = check_app_change(V, "dana", ["apps", "GRAFANA"], {"enabled": False}, admin=admin(False))
check("a change is the body over the stored app (a disable keeps the rest, the custom section unchanged)",
      out["enabled"] is False and out["custom"] == GRAFANA["custom"] and out["upstream"]["port"] == 3000
      and not ASKED, out)
why = refused(V, "dana", ["apps", "grafana"], {"custom": "location /x/ {\n}"}, admin=admin(False))
check("negative: a custom section changed by someone who is not a Domain Admin is refused, saying so",
      "Domain Admins" in why and ASKED == ["dana"], why)
check("...by a Domain Admin it passes", check_app_change(V, "erin", ["apps", "grafana"], {"custom": ""},
                                                          admin=admin(True))["custom"] == "")
ASKED.clear()
check("...and root on the host (no caller) is not asked", check_app_change(
    V, None, ["apps"], {"name": "x", "upstream": {"host": "x", "port": 1}, "custom": "gzip on;"},
    admin=admin(False))["name"] == "x" and not ASKED, ASKED)
why = refused(V, "dana", ["apps"], {"name": "y", "upstream": {"host": "y", "port": 1}, "custom": "gzip on;"},
              admin=admin(False))
check("negative: ...an add with a custom section is a change of it too", "Domain Admins" in why, why)
why = refused(V, "dana", ["apps"], {"name": "kc", "upstream": {"host": "keycloak", "port": 8080}}, admin=admin(True))
check("negative: an upstream that is one of fabric's own containers: fabriclib's refusal", "keycloak" in why, why)
why = refused(V, "dana", ["apps"], {"name": "grafana", "upstream": {"host": "g2", "port": 1}}, admin=admin(True))
check("negative: a name another app has", why.startswith("ValidationError") and "grafana" in why, why)
why = refused(V, "dana", ["apps", "nope"], {"enabled": False}, admin=admin(True))
check("negative: a change of an app not there is NotFound", why.startswith("NotFound") and "nope" in why, why)
why = refused(V, "dana", ["apps"], ["not", "an", "object"], admin=admin(True))
check("negative: a body that is not an object", why.startswith("ValidationError"), why)
check("nothing checked changed the settings given", V["proxied_apps"] == [GRAFANA] and NotFound)

print("FAILED" if FAILED else "all passed")
sys.exit(1 if FAILED else 0)
