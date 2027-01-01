#!/usr/bin/env python3
"""The sign-in gate at an apps Apply (proxy/sync_apps_gate, gate_wanted, write_gate_files; manual 1.8.10.9): wanted
while an enabled app requires sign-in; its files written (secrets root 0600, the settings for its group); while wanted,
Keycloak's client converged and the gate started, a refusal by either saying why; once not, its unit removed and the
client deleted, a Keycloak that does not answer then a warning only. The unit, image and Keycloak are stood in for
here; the sandbox (tests/sandbox/run.sh) runs the real ones.

    sudo python3 tests/proxy/sync_apps_gate_test.py      (root: the files' owners)
"""
import os
import stat
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))
import fabriclib.proxy.sync_apps_gate as sg  # noqa: E402
from fabriclib.common.errors import ValidationError  # noqa: E402
from fabriclib.common.jinja_env import jinja_env  # noqa: E402
from fabriclib.proxy.gate_wanted import gate_wanted  # noqa: E402
from fabriclib.setup.errors import SetupError  # noqa: E402

FAILED = 0


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {detail}"))


check("wanted: an enabled app that signs in (sign-in on unless set off); not a disabled one, nor one without sign-in",
      gate_wanted({"proxied_apps": [{"name": "a"}]})
      and gate_wanted({"proxied_apps": [{"name": "a", "sign_in": False}, {"name": "b", "sign_in": "yes"}]})
      and not gate_wanted({"proxied_apps": [{"name": "a", "enabled": "off"}, {"name": "b", "sign_in": False}]})
      and not gate_wanted({}))

base = tempfile.mkdtemp()
os.makedirs(os.path.join(base, "stepca", "data", "certs"))
with open(os.path.join(base, "stepca", "data", "certs", "root_ca.crt"), "w") as f:
    f.write("ROOT CA\n")
V = {"deploy_base_dir": base, "install_apps_auth": True, "domain": "lab.example", "hostname_keycloak": "sso.lab.example",
     "webui_realm": "lab.example", "service_users": {"appsauth": {"uid": 615, "gid": 615}},
     "proxied_apps": [{"name": "grafana", "sign_in": True, "enabled": True}]}
S = {"apps_oidc_secret": "client-secret-x", "apps_cookie_secret": "cookie-secret-y"}
ENV = jinja_env(os.path.join(ROOT, "templates"))
UNITS = [{"service": "nginx"}, {"service": "fabric-apps-auth", "enabled": True}]
CALLS = []


class KC:
    def __init__(self, fail=False):
        self.fail = fail


def admin(v, s, fail=False):
    if fail:
        raise OSError("connection refused")
    return KC(), "lab.example"


def install(paths, v, units, stopped=()):
    CALLS.append(("install", [u["service"] for u in units]))
    return {"restart": set(), "rebuild": set(), "daemon_reload": bool(stopped), "stopped": set(stopped)}


sg.install_service_units = install
sg.ensure_apps_client = lambda kc, realm, v, secret: CALLS.append(("client", secret)) or "created"
sg.remove_retired_client = lambda kc, realm, cid: CALLS.append(("remove", cid)) or True
sg.start_unit = lambda unit, container, restart: CALLS.append(("start", unit, container, restart)) or "started"
PATHS = {"base": base}

out = sg.sync_apps_gate(PATHS, V, S, ENV, UNITS, admin=admin)
folder = os.path.join(base, "apps-auth")
env_mode = stat.S_IMODE(os.stat(os.path.join(folder, "secrets.env")).st_mode)
cfg = open(os.path.join(folder, "oauth2-proxy.cfg")).read()
check("wanted: the files (secrets root 0600 with both secrets, the settings without them, the CA), the unit alone, the "
      "client, the gate started (a restart: its files changed)",
      env_mode == 0o600 and "client-secret-x" in open(os.path.join(folder, "secrets.env")).read()
      and "client-secret-x" not in cfg and 'client_id = "fabric-apps"' in cfg
      and open(os.path.join(folder, "root_ca.crt")).read() == "ROOT CA\n"
      and CALLS == [("install", ["fabric-apps-auth"]), ("client", "client-secret-x"),
                    ("start", "fabric-apps-auth", "apps-auth", True)]
      and out == {"gate": "started", "client": "created", "warning": ""}, (out, CALLS, oct(env_mode)))
page = open(os.path.join(folder, "templates", "error.html")).read()
check("wanted: the gate's error page is fabric's, with the parts oauth2-proxy fills in",
      "{{ .Message }}" in page and "{{ .StatusCode }}" in page and "{%" not in page and 'href="/.fabric/theme.css"' in page
      and 'custom_templates_dir = "/etc/oauth2-proxy/templates"' in cfg and "Last updated" not in page, page)
CALLS.clear()
sg.sync_apps_gate(PATHS, V, S, ENV, UNITS, admin=admin)
check("again with nothing changed: no restart asked", CALLS[-1] == ("start", "fabric-apps-auth", "apps-auth", False),
      CALLS)


def refused(fn):
    try:
        fn()
        return ""
    except ValidationError as e:
        return str(e)


CALLS.clear()
why = refused(lambda: sg.sync_apps_gate(PATHS, V, S, ENV, UNITS, admin=lambda v, s: admin(v, s, fail=True)))
check("negative: Keycloak not answering while the gate is wanted: refused, saying so, the gate not started",
      "Keycloak did not take" in why and "connection refused" in why and not [c for c in CALLS if c[0] == "start"],
      (why, CALLS))
sg.start_unit = lambda unit, container, restart: (_ for _ in ()).throw(SetupError("apps-auth unhealthy\nlog..."))
why = refused(lambda: sg.sync_apps_gate(PATHS, V, S, ENV, UNITS, admin=admin))
check("negative: the gate not healthy: refused, saying so in one line", why ==
      "the sign-in gate (apps-auth) did not come up healthy: apps-auth unhealthy", why)

OFF = {**V, "install_apps_auth": False}
CALLS.clear()
sg.install_service_units = lambda p, v, u: install(p, v, u, stopped={"fabric-apps-auth"})
out = sg.sync_apps_gate(PATHS, OFF, S, ENV, UNITS, admin=admin)
check("not wanted any more: the unit removed, its folder (settings, secrets) deleted, the client deleted",
      out == {"gate": "removed", "client": "removed", "warning": ""} and ("remove", "fabric-apps") in CALLS
      and not os.path.exists(folder), (out, CALLS))
out = sg.sync_apps_gate(PATHS, OFF, S, ENV, UNITS, admin=lambda v, s: admin(v, s, fail=True))
check("negative: ...with Keycloak not answering, the gate still goes; the client left is a warning",
      out["gate"] == "removed" and "connection refused" in out["warning"], out)
sg.install_service_units = install
CALLS.clear()
out = sg.sync_apps_gate(PATHS, OFF, S, ENV, UNITS, admin=admin)
check("never installed: nothing asked of Keycloak", out == {"gate": "off", "client": "", "warning": ""}
      and not [c for c in CALLS if c[0] == "remove"], (out, CALLS))

print("FAILED" if FAILED else "all passed")
sys.exit(1 if FAILED else 0)
