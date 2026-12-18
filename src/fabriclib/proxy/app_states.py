import os

from fabriclib.dns.common.own_names import OFF
from fabriclib.proxy.load_apps_state import load_apps_state
from fabriclib.proxy.probe_apps import probe_apps

DOWN = (502, 503, 504)


def app_states(v, base, live=False, state=None, probe=probe_apps):
    """Purpose: each proxied app and its state, for `fabricctl apps list`, `fabricctl status`, doctor and the console
             (manual 1.8.10.13): served, up or down (its upstream does not answer), failed (left out by the fallback,
             or its Apply failed, with why), disabled, not applied yet, or waiting for Keycloak (it signs in, and the
             install has none: a placeholder is served).
    Inputs:  v — the settings (proxied_apps as stored, domain, ip_nginx, install_keycloak); base — the deploy base;
             live — also ask nginx for each served app (probe_apps: up or down); state — load_apps_state()'s record
             (tests; default read it); probe — probe_apps (tests).
    Returns: [{"name", "fqdn", "upstream" ("scheme://host:port"), "sign_in", "enabled", "state" ("up", "down",
             "served", "failed", "disabled", "not applied" or "waiting for Keycloak"), "why"}], in the
             settings' order.
    Fails:   never.
    Feeds:   proxy/run_apps_command (`fabricctl apps list`), agent's GET /v1/apps, system/show_app_states (status).
    Notes:   "served" is an app whose file nginx was given (apps.run); "not applied", one the settings hold that no
             Apply has served yet."""
    state = state if state is not None else load_apps_state()
    domain = str(v.get("domain") or "")
    run = os.path.join(base, "nginx", "config", "apps.run")
    given = {f[:-5] for f in os.listdir(run) if f.endswith(".conf")} if os.path.isdir(run) else set()
    keycloak = str(v.get("install_keycloak", False)).lower() not in OFF      # as vars.yaml.j2's install_apps_auth
    rows = []
    for a in v.get("proxied_apps") or []:
        if not isinstance(a, dict):
            continue
        name = str(a.get("name") or "").lower()
        up = a.get("upstream") or {}
        row = {"name": name, "fqdn": f"{name}.{domain}",
               "upstream": f"{up.get('scheme') or 'http'}://{up.get('host')}:{up.get('port')}",
               "sign_in": str(a.get("sign_in", True)).lower() not in OFF,
               "enabled": str(a.get("enabled", True)).lower() not in OFF, "state": "served", "why": ""}
        if not row["enabled"]:
            row["state"] = "disabled"
        elif name in (state.get("failed") or {}):
            row.update(state="failed", why=state["failed"][name])
        elif name not in given:
            row["state"] = "not applied"
        elif row["sign_in"] and not keycloak:   # served a placeholder, never the app without its sign-in (1.8.10.9)
            row.update(state="waiting for Keycloak", why="it requires sign-in, and this install has no Keycloak: "
                                                         "a placeholder is served until there is one")
        rows.append(row)
    served = [r["name"] for r in rows if r["state"] == "served"]
    if live and served:
        got = probe(v, base, served)
        for r in rows:
            if r["name"] in served:
                if got["apps"].get(r["name"]):
                    r.update(state="failed", why=got["apps"][r["name"]])
                else:
                    r["state"] = "down" if got["codes"].get(r["name"]) in DOWN else "up"
    return rows
