#!/usr/bin/env python3
"""The Proxied apps page's read (proxy/apps_overview; manual 1.8.10.12): each app's row with its stored settings and the
file nginx runs for it, what nginx runs and the last Apply; an app nginx has no file for reads "" and the read never
fails. The states themselves: tests/proxy/nginx_apps_check.py (real nginx).

    python3 tests/proxy/apps_overview_test.py
"""
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))
import fabriclib.proxy.apps_overview as ao  # noqa: E402

FAILED = 0


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {detail}"))


base = tempfile.mkdtemp()
run = os.path.join(base, "nginx", "config", "apps.run")
os.makedirs(run)
with open(os.path.join(run, "grafana.conf"), "w") as f:
    f.write("server { server_name grafana.lab.example; }\n")
GRAFANA = {"name": "grafana", "upstream": {"host": "grafana", "port": 3000}}
V = {"deploy_base_dir": base, "domain": "lab.example", "proxied_apps": [GRAFANA, {"name": "wiki"}]}
ao.load_apps_state = lambda: {"running": "apps.good", "why": "the last set failed its test",
                              "apply": {"by": "dana", "ok": False}}
SEEN = []


def states(v, b, live, state):
    SEEN.append((b, live, state["running"]))
    return [{"name": "grafana", "state": "up"}, {"name": "wiki", "state": "not applied"}]


out = ao.apps_overview(V, live=False, states=states)
rows = {r["name"]: r for r in out["apps"]}
check("each app's row: its stored settings and the file nginx runs for it",
      rows["grafana"]["settings"] is GRAFANA and "server_name grafana.lab.example" in rows["grafana"]["file"])
check("negative: an app nginx has no file for reads \"\", never failing", rows["wiki"]["file"] == ""
      and rows["wiki"]["settings"] == {"name": "wiki"})
check("what nginx runs, why, the last Apply, the domain and the default network",
      out["running"] == "apps.good" and "failed" in out["why"] and out["apply"]["by"] == "dana"
      and out["domain"] == "lab.example" and out["network"] == "10.255.1.0/24", out)
check("the states asked of app_states at the deploy base, live as asked", SEEN == [(base, False, "apps.good")], SEEN)

print("FAILED" if FAILED else "all passed")
sys.exit(1 if FAILED else 0)
