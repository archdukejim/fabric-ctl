#!/usr/bin/env python3
"""The Proxied apps page's held changes (agent/pending_apps; manual 1.8.10.10, 1.8.10.12): which routes are the page's,
each change in a sentence on the Review, the app each changes as the settings hold it, the key, the check when it is
held (fabriclib's refusals, a remove of an app not there), and the page's Apply calling proxy/apply_apps (stood in for
here: tests/proxy/nginx_apps_check.py and the sandbox run the real one).

    python3 tests/agent/pending_apps_test.py
"""
import os
import sys
import types

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))
import agent.pending_apps as pa  # noqa: E402
from fabriclib.common.errors import NotFound, ValidationError  # noqa: E402

FAILED = 0


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {detail}"))


GRAFANA = {"name": "grafana", "upstream": {"host": "grafana", "port": 3000}}
V = {"domain": "lab.example", "hostname": "core", "host_ip": "192.168.7.53", "proxied_apps": [GRAFANA]}
ADD = {"name": "gitea", "upstream": {"host": "gitea", "port": 3000}}

check("the page's routes: add, change, remove; not another",
      [pa.apps_page_of(r) for r in (["apps"], ["apps", "x"], ["apps", "x", "delete"], ["apps", "x", "y"],
                                    ["zones"])] == ["apps", "apps", "apps", None, None])
check("each change in a sentence", [pa.describe_apps(r, b) for r, b in (
    (["apps"], ADD), (["apps", "grafana"], {"enabled": False}), (["apps", "grafana"], {"enabled": True}),
    (["apps", "grafana"], {"name": "graf", "upstream": {"host": "g", "port": 1}}),
    (["apps", "grafana", "delete"], {}))] == [
    "Add proxied app gitea (gitea:3000)", "Disable proxied app grafana", "Enable proxied app grafana",
    "Change proxied app grafana (renamed graf) (g:1)", "Remove proxied app grafana"])
check("the app as the settings hold it: the stored one for a change, None for an add",
      pa.apps_state(["apps", "GRAFANA"], {}, V) is GRAFANA and pa.apps_state(["apps"], ADD, V) is None)
check("the key: the app's name", pa.apps_key(["apps", "Grafana"], {}) == ("apps", "grafana")
      and pa.apps_key(["apps"], ADD) == ("apps", "gitea"))

check("an add and a remove of an app there pass the check when held",
      pa.apps_check(V, "dana", ["apps"], ADD, admin=lambda v, c: False) is None
      and pa.apps_check(V, "dana", ["apps", "grafana", "delete"], {}) is None)
for route, body, words, kind in (
        (["apps"], {"name": "kc", "upstream": {"host": "keycloak", "port": 8080}}, "keycloak", ValidationError),
        (["apps", "grafana"], {"custom": "gzip on;"}, "Domain Admins", ValidationError),
        (["apps", "nope", "delete"], {}, "no proxied app named nope", NotFound)):
    try:
        pa.apps_check(V, "dana", route, body, admin=lambda v, c: False)
        why = ""
    except ValidationError as exc:
        why = exc
    check(f"negative: held {'/'.join(route)} refused ({words})", isinstance(why, kind) and words in str(why), why)

CALLED = []
sys.modules["fabriclib.proxy.apply_apps"] = types.SimpleNamespace(
    apply_apps=lambda actor, source: CALLED.append((actor, source)) or {"cert_errors": {"old": "step-ca refused"}})
what, fn = pa.apps_finish([["apps"]])
note = fn("dana")
check("the page's Apply: proxy/apply_apps once, as the web, a certificate it could not revoke in its row's note",
      "nginx" in what and CALLED == [("dana", "web")] and "old's old certificate: step-ca refused" in note, note)

print("FAILED" if FAILED else "all passed")
sys.exit(1 if FAILED else 0)
