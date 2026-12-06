#!/usr/bin/env python3
"""fabric-agent's Proxied apps changes (agent/post_apps; manual 1.8.10.12), routed to fabriclib on a settings dict:
an add, a change (renamed), a remove, each saved and audited; the refusals (a custom section by someone not a Domain
Admin, an app not there, another route) save nothing; the routes' permissions. The real routes on a running install:
tests/sandbox/run.sh.

    python3 tests/agent/post_apps_test.py
"""
import contextlib
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))
import agent.check_app_change as cac  # noqa: E402
import agent.post_apps as pa  # noqa: E402
import fabriclib.proxy.remove_app as ra  # noqa: E402
import fabriclib.proxy.save_app as sa  # noqa: E402
from agent.route_not_found import RouteNotFound  # noqa: E402
from fabriclib.common.errors import NotFound, ValidationError  # noqa: E402
from fabriclib.rbac.permissions import BUNDLES  # noqa: E402
from fabriclib.rbac.required_permission import required_permission  # noqa: E402

FAILED = 0


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {detail}"))


DATA = {"domain": "lab.example", "hostname": "core", "host_ip": "192.168.7.53",
        "proxied_apps": [{"name": "grafana", "upstream": {"host": "grafana", "port": 3000}}]}
AUDIT = []


@contextlib.contextmanager
def nolock():
    yield


def save(data):
    DATA.update(data)


IO = (lambda: DATA, save)
pa.save_app = lambda actor, app, old_name=None, source="cli": sa.save_app(actor, app, old_name, source, IO, nolock)
pa.remove_app = lambda actor, name, source="cli": ra.remove_app(actor, name, source, IO, nolock)
sa.write_audit = ra.write_audit = lambda *a: AUDIT.append(a[1:4])
cac.is_domain_admin = lambda v, caller: caller == "erin"


def call(route, body, caller="dana"):
    try:
        return pa.post_apps(route, caller, body, caller, load=lambda: DATA), ""
    except (ValidationError, RouteNotFound) as exc:
        return None, f"{type(exc).__name__}: {exc}"


def names():
    return [a["name"] for a in DATA["proxied_apps"]]


out, _ = call(["apps"], {"name": "Gitea", "upstream": {"host": "gitea", "port": "3000"}})
check("an add: saved normalized, audited as the web", out["name"] == "gitea" and names() == ["grafana", "gitea"]
      and AUDIT[-1][0] == "PROXY_APP_ADD" and AUDIT[-1][2] == "web", (out, AUDIT))
out, _ = call(["apps", "gitea"], {"name": "git", "max_body": "64m"})
check("a change, renamed: the body over the stored app", out["name"] == "git" and out["max_body"] == "64m"
      and out["upstream"]["host"] == "gitea" and names() == ["grafana", "git"], out)
n = len(AUDIT)
out, why = call(["apps", "git"], {"custom": "gzip on;"})
check("negative: a custom section by someone not a Domain Admin: refused, nothing saved or audited",
      "Domain Admins" in why and not DATA["proxied_apps"][1].get("custom") and len(AUDIT) == n, why)
out, why = call(["apps", "git"], {"custom": "gzip on;"}, caller="erin")
check("...by a Domain Admin: saved, the audit naming the custom section", out["custom"] == "gzip on;"
      and "custom=changed" in AUDIT[-1][1], AUDIT[-1])
out, why = call(["apps", "nope"], {"enabled": False})
check("negative: a change of an app not there: NotFound", why.startswith("NotFound"), why)
out, why = call(["apps", "git", "delete"], {})
check("a remove: gone, audited", names() == ["grafana"] and AUDIT[-1][0] == "PROXY_APP_REMOVE", AUDIT[-1])
out, why = call(["apps", "git", "delete"], {})
check("negative: a remove of an app not there: NotFound, nothing saved", why.startswith("NotFound")
      and names() == ["grafana"], why)
out, why = call(["apps", "grafana", "x", "y"], {})
check("negative: another route: RouteNotFound", why.startswith("RouteNotFound") and NotFound, why)

# covers: agent:get.apps -
check("the routes' permissions: reading needs proxy:read, every change proxy:write; only the admin bundle changes "
      "apps, the auditor reads them, the helpdesk neither",
      required_permission("GET", ["apps"]) == "proxy:read"
      and {required_permission("POST", r) for r in (["apps"], ["apps", "x"], ["apps", "x", "delete"])} == {"proxy:write"}
      and [b for b, perms in BUNDLES.items() if "proxy:write" in perms] == ["admin"]
      and "proxy:read" in BUNDLES["fabric-auditor"] and "proxy:read" not in BUNDLES["fabric-helpdesk"])

print("FAILED" if FAILED else "all passed")
sys.exit(1 if FAILED else 0)
