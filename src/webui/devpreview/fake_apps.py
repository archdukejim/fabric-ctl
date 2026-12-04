from webui.devpreview.fabric_rules import ValidationError

SAMPLE_APPS = [
    {"name": "grafana", "upstream": {"host": "grafana", "port": 3000, "scheme": "http"}, "sign_in": True,
     "sign_in_groups": ["Ops team"], "websockets": True, "max_body": "16m", "rate": {"per_second": 10, "burst": 50},
     "custom": "location /api/ {\n    proxy_read_timeout 120s;\n}", "enabled": True},
    {"name": "wiki", "upstream": {"host": "192.168.7.20", "port": 8443, "scheme": "https"}, "sign_in": False,
     "sign_in_groups": [], "websockets": False, "max_body": "64m", "rate": {"per_second": 10, "burst": 50},
     "custom": "", "enabled": True},
    {"name": "old-blog", "upstream": {"host": "blog", "port": 2368, "scheme": "http"}, "sign_in": True,
     "sign_in_groups": [], "websockets": True, "max_body": "16m", "rate": {"per_second": 10, "burst": 50},
     "custom": "", "enabled": False}]
STATES = {"grafana": ("up", ""), "wiki": ("down", ""), "old-blog": ("disabled", "")}
DOMAIN = "lan.example"


def _apps(state):
    """Purpose: the preview's proxied apps, made the first time they are read.
    Inputs:  state — DevState.
    Returns: {"apps": [stored entries], "states": {name: (state, why)}}.
    Fails:   never.
    Feeds:   fake_apps, apps_thing."""
    return state.data.setdefault("apps", {"apps": [dict(a) for a in SAMPLE_APPS], "states": dict(STATES)})


def apps_thing(state, route, body):
    """Purpose: the app a held change changes, as the preview holds it (fake_pending's read of the thing).
    Inputs:  state — DevState; route — segments after /v1/; body — the change's body.
    Returns: the stored entry, or None (an add).
    Fails:   never.
    Feeds:   fake_pending._thing."""
    name = (route[1] if len(route) > 1 else str(body.get("name") or "")).lower()
    return next((a for a in _apps(state)["apps"] if a["name"] == name), None)


def apps_applied(state):
    """Purpose: the page's Apply in the preview: every enabled app served (nothing is put in front of any nginx).
    Inputs:  state — DevState.
    Returns: "" (its row's note).
    Fails:   never.
    Feeds:   fake_pending._finish."""
    data = _apps(state)
    data["states"] = {a["name"]: (("up" if a["enabled"] else "disabled"), "") for a in data["apps"]}
    return ""


def _file(app):
    """Purpose: the nginx file the real code renders for an app (proxy/render_app_conf), for the page's "What nginx
             gets".
    Inputs:  app — a stored entry.
    Returns: str ("" when the templates cannot be read here).
    Fails:   never.
    Feeds:   fake_apps."""
    try:
        import os
        import jinja2
        from fabriclib.proxy.normalize_proxied_apps import normalize_proxied_apps
        from fabriclib.proxy.render_app_conf import render_app_conf
        root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "templates")
        env = jinja2.Environment(loader=jinja2.FileSystemLoader(root), trim_blocks=True, lstrip_blocks=True)
        one = normalize_proxied_apps({"domain": DOMAIN, "hostname": "fabric", "proxied_apps": [app]})[0]
        return render_app_conf(env, one, DOMAIN)
    except Exception:                          # the preview shows the page without it
        return ""


def apps_check(state, route, body, who=None):
    """Purpose: a Proxied apps change checked as the agent checks it (agent/check_app_change): fabriclib's own checks
             of the settings with it, and a custom section changed only by the preview's full set (as a Domain
             Admin) when who is given.
    Inputs:  state — DevState; route — ["apps"] or ["apps", <name>]; body — dict; who — the preview's person, or
             None at hold (the agent checks Domain Admins there too; the preview at Apply only).
    Returns: (the stored entry or None, the entry as it will be stored, the whole list normalized).
    Fails:   ValidationError with the agent's reasons.
    Feeds:   fake_apps, fake_pending._check."""
    from fabriclib.proxy.normalize_proxied_apps import normalize_proxied_apps
    data = _apps(state)
    old = None if len(route) == 1 else next((a for a in data["apps"] if a["name"] == route[1].lower()), None)
    if len(route) == 2 and old is None:
        raise ValidationError(f"no proxied app named {route[1]}")
    app = {**(old or {}), **body}
    if who is not None and str(app.get("custom") or "").strip() != str((old or {}).get("custom") or "").strip() \
            and len(who["perms"]) < 40:            # the preview's full set stands for a Domain Admin
        raise ValidationError("a custom nginx section is written or changed only by the domain's Domain Admins "
                              "(manual 1.8.10.12)")
    trial = [app if a is old else a for a in data["apps"]] + ([app] if old is None else [])
    checked = normalize_proxied_apps({"domain": DOMAIN, "hostname": "fabric", "host_ip": "192.168.7.53",
                                      "proxied_apps": trial})
    return old, checked[[a is app for a in trial].index(True)], checked


def fake_apps(state, who, route, body):
    """Purpose: the fake agent's Proxied apps routes (manual 1.8.10.12): the read, add, change (the fields given over
             the stored ones) and remove, checked by fabriclib's own checks; a custom section changed only by the
             preview's full set (as a Domain Admin).
    Inputs:  state — DevState; who — {"user", "perms"}; route — segments after /v1/; body — dict.
    Returns: the agent's answer, or None for another route.
    Fails:   ValidationError with the agent's reasons.
    Feeds:   fake_agent."""
    if route[:1] != ["apps"]:
        return None
    data = _apps(state)
    if body is None or route == ["apps"] and not body:            # the read
        rows = []
        for a in data["apps"]:
            st, why = data["states"].get(a["name"], ("not applied", ""))
            up = a["upstream"]
            rows.append({"name": a["name"], "fqdn": f"{a['name']}.{DOMAIN}", "state": st, "why": why,
                         "upstream": f"{up['scheme']}://{up['host']}:{up['port']}", "sign_in": a["sign_in"],
                         "enabled": a["enabled"], "settings": a,
                         "file": _file(a) if st not in ("disabled", "not applied") else ""})
        return {"apps": rows, "running": "apps.d", "why": "", "apply": {}, "domain": DOMAIN,
                "network": "10.255.1.0/24"}
    names = [a["name"] for a in data["apps"]]
    if route[2:] == ["delete"]:
        if route[1] not in names:
            raise ValidationError(f"no proxied app named {route[1]}")
        data["apps"] = [a for a in data["apps"] if a["name"] != route[1]]
        return {"name": route[1]}
    old, stored, checked = apps_check(state, route, body, who)
    data["apps"] = checked
    if old is not None and stored["name"] != old["name"]:
        data["states"].pop(old["name"], None)
    data["states"][stored["name"]] = ("not applied", "")
    return stored
