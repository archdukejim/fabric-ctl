import os

from fabriclib.proxy.app_states import app_states
from fabriclib.proxy.load_apps_state import load_apps_state


def apps_overview(v, live=True, states=app_states):
    """Purpose: the Proxied apps page's read (manual 1.8.10.12): each app's settings and state, the file nginx was
             given for it (shown beside its custom section, 1.8.10.7), what nginx runs and the last Apply.
    Inputs:  v — vars (deploy_base_dir, proxied_apps, domain, other_apps_subnet); live — ask nginx whether each app
             answers (up or down); states — app_states (tests).
    Returns: {"apps": [app_states' row + "settings" (the stored entry) + "file" (its text in apps.run, "" when nginx
             has none)], "running", "why", "apply" (load_apps_state's), "domain", "network" (other_apps_subnet)}.
    Fails:   never.
    Feeds:   agent's GET /v1/apps (agent/get_route READS)."""
    base = str(v.get("deploy_base_dir") or "/opt")
    state = load_apps_state()
    rows = states(v, base, live=live, state=state)
    stored = {str(a.get("name") or "").lower(): a for a in v.get("proxied_apps") or [] if isinstance(a, dict)}
    run = os.path.join(base, "nginx", "config", "apps.run")
    for r in rows:
        r["settings"] = stored.get(r["name"], {})
        try:
            with open(os.path.join(run, f"{r['name']}.conf")) as f:
                r["file"] = f.read()
        except OSError:
            r["file"] = ""
    return {"apps": rows, "running": state.get("running", ""), "why": state.get("why", ""),
            "apply": state.get("apply") or {}, "domain": str(v.get("domain") or ""),
            "network": str(v.get("other_apps_subnet") or "10.255.1.0/24")}
