#!/usr/bin/env python3
"""Each proxied app's state (proxy/app_states; manual 1.8.10.13): served, disabled, not applied, failed, and waiting for
Keycloak (an app that signs in on an install without it is served a placeholder, 1.8.10.9).

    python3 tests/proxy/app_states_test.py
"""
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))
from fabriclib.proxy.app_states import app_states  # noqa: E402

FAILED = 0


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {detail}"))


base = tempfile.mkdtemp()
try:
    run = os.path.join(base, "nginx", "config", "apps.run")
    os.makedirs(run)
    for name in ("notes", "wiki", "bad"):
        open(os.path.join(run, f"{name}.conf"), "w").close()
    apps = [{"name": "notes", "upstream": {"host": "notes", "port": 80}},
            {"name": "wiki", "upstream": {"host": "wiki", "port": 80}, "sign_in": False},
            {"name": "bad", "upstream": {"host": "bad", "port": 80}},
            {"name": "new", "upstream": {"host": "new", "port": 80}},
            {"name": "off", "upstream": {"host": "off", "port": 80}, "enabled": "false"}]
    state = {"failed": {"bad": "nginx refused it"}}
    with_kc = {r["name"]: r for r in app_states({"domain": "lab.example", "install_keycloak": True,
                                                  "proxied_apps": apps}, base, state=state)}
    check("positive: with Keycloak, a served app that signs in is served",
          with_kc["notes"]["state"] == "served" and with_kc["notes"]["fqdn"] == "notes.lab.example", with_kc["notes"])
    check("positive: failed, not applied and disabled as before",
          (with_kc["bad"]["state"], with_kc["bad"]["why"], with_kc["new"]["state"], with_kc["off"]["state"])
          == ("failed", "nginx refused it", "not applied", "disabled"), with_kc)
    no_kc = {r["name"]: r for r in app_states({"domain": "lab.example", "install_keycloak": False,
                                                "proxied_apps": apps}, base, state=state)}
    check("negative: without Keycloak, an app that signs in is waiting for Keycloak, saying a placeholder is served",
          no_kc["notes"]["state"] == "waiting for Keycloak" and "placeholder" in no_kc["notes"]["why"], no_kc["notes"])
    check("positive: without Keycloak, an app with no sign-in is served",
          no_kc["wiki"]["state"] == "served", no_kc["wiki"])
    probed = []
    app_states({"domain": "lab.example", "install_keycloak": False, "proxied_apps": apps}, base, live=True,
               state=state, probe=lambda v, b, names: probed.extend(names) or {"apps": {}, "codes": {}})
    check("positive: a placeholder is not probed as the app (its 503 is not the app being down)",
          probed == ["wiki"], probed)
finally:
    shutil.rmtree(base)
print(f"\n{'all passed' if not FAILED else f'{FAILED} failed'}")
sys.exit(1 if FAILED else 0)
