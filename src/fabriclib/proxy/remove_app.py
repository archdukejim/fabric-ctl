from fabriclib.common.errors import NotFound
from fabriclib.common.load_vars import load_vars
from fabriclib.common.save_vars import save_vars
from fabriclib.common.vars_lock import vars_lock
from fabriclib.common.write_audit import write_audit


def remove_app(actor, name, source="cli", data_io=(load_vars, save_vars), lock=vars_lock):
    """Purpose: take a proxied app out of the settings (manual 1.8.10.6); the next Apply (proxy/apply_apps) removes its
             file, its name in DNS and its certificate, revoked.
    Inputs:  actor — who (audit); name — the app's name; source — "cli" or "web"; data_io, lock — (load_vars,
             save_vars) and vars_lock (tests).
    Returns: the removed entry.
    Fails:   NotFound: no app of that name. OSError from the settings file.
    Feeds:   agent/post_apps (the console), proxy/run_apps_command (`fabricctl apps remove`).
    Notes:   audited PROXY_APP_REMOVE."""
    load, save = data_io
    name = str(name or "").strip().lower()
    with lock():
        data = load()
        apps = list(data.get("proxied_apps") or [])
        keep = [a for a in apps if not (isinstance(a, dict) and str(a.get("name") or "").lower() == name)]
        if len(keep) == len(apps):
            raise NotFound(f"no proxied app named {name}")
        gone = next(a for a in apps if isinstance(a, dict) and str(a.get("name") or "").lower() == name)
        data["proxied_apps"] = keep
        save(data)
    write_audit(actor, "PROXY_APP_REMOVE", f"app={name}", source)
    return gone
