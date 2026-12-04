OFF = ("false", "off", "no", "0")


def gate_wanted(v):
    """Purpose: whether the proxied apps' sign-in gate is wanted (manual 1.8.10.9): an enabled app requires sign-in
             (sign_in is on unless set off). The same rule as vars.yaml.j2's install_apps_auth, which also needs
             Keycloak.
    Inputs:  v — the settings (proxied_apps, stored or normalized).
    Returns: bool.
    Fails:   never.
    Feeds:   system/plan_memory (its 64 MiB), proxy/sync_apps_gate."""
    return any(isinstance(a, dict) and str(a.get("enabled", True)).lower() not in OFF
               and str(a.get("sign_in", True)).lower() not in OFF for a in v.get("proxied_apps") or [])
