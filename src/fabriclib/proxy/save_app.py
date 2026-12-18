from fabriclib.common.errors import NotFound, ValidationError
from fabriclib.common.load_vars import load_vars
from fabriclib.common.save_vars import save_vars
from fabriclib.common.vars_lock import vars_lock
from fabriclib.common.write_audit import write_audit
from fabriclib.proxy.normalize_proxied_apps import normalize_proxied_apps


def _admin_record(data, name):
    """Purpose: whether the site's zone holds a record of this name that is the admin's own, not fabric's (an app's
             name is a CNAME fabric provides, so it cannot sit beside one, 1.2.13).
    Inputs:  data — vars.yaml as installed (dns.dynamic_zone_var, dns_fabric_own); name — the app's name.
    Returns: the record's type, or "" when there is none.
    Fails:   never.
    Feeds:   save_app."""
    zone = ((data.get("dns") or {}).get("dynamic_zone_var") or {})
    own = data.get("dns_fabric_own") or {}
    for rtype, records in zone.items():
        if not isinstance(records, list):
            continue
        mine = own.get(rtype) or []
        for r in records:
            if isinstance(r, dict) and str(r.get("name") or "").lower() == name and r not in mine:
                return rtype
    return ""


def save_app(actor, app, old_name=None, source="cli", data_io=(load_vars, save_vars), lock=vars_lock):
    """Purpose: add a proxied app, or change one (renamed too), in the settings (manual 1.8.10.5, 1.8.10.12); Apply
             (proxy/apply_apps) puts it in front of nginx.
    Inputs:  actor — who (audit); app — the app's settings as given (normalize_proxied_apps' fields); old_name — the
             app changed, or None to add one; source — "cli" or "web"; data_io, lock — (load_vars, save_vars) and
             vars_lock (tests).
    Returns: the app as stored, normalized.
    Fails:   NotFound: old_name is no app. ValidationError, nothing written: normalize_proxied_apps' refusals of the
             whole list with it (naming the app), or an admin's own record of the new name in the site's zone.
    Feeds:   agent/post_apps (the console), proxy/run_apps_command (`fabricctl apps add|set`).
    Notes:   audited PROXY_APP_ADD or PROXY_APP_CHANGE, naming the app; a change of the custom section names it too
             (it takes Domain Admins: checked by the caller, 1.8.10.12)."""
    load, save = data_io
    with lock():
        data = load()
        apps = list(data.get("proxied_apps") or [])
        names = [str(a.get("name") or "").lower() for a in apps if isinstance(a, dict)]
        new, was_custom = dict(app), ""
        if old_name is not None:
            old = str(old_name).lower()
            if old not in names:
                raise NotFound(f"no proxied app named {old}")
            at = names.index(old)
            was_custom = str(apps[at].get("custom") or "").strip()
            apps[at] = new
        else:
            apps.append(new)
        checked = normalize_proxied_apps({**data, "proxied_apps": apps})
        stored = checked[at] if old_name is not None else checked[-1]
        if (old_name is None or stored["name"] != str(old_name).lower()):
            rtype = _admin_record(data, stored["name"])
            if rtype:
                raise ValidationError(f"proxied app {stored['name']}: the site's zone already has your own {rtype} "
                                      f"record {stored['name']}: rename or remove it first")
        data["proxied_apps"] = checked
        save(data)
    changed = stored["custom"] != (was_custom if old_name is not None else "")
    custom = " custom=changed" if changed else ""
    write_audit(actor, "PROXY_APP_CHANGE" if old_name is not None else "PROXY_APP_ADD",
                f"app={stored['name']}" + (f" was={old_name}" if old_name and str(old_name).lower() != stored["name"]
                                           else "") + f" upstream={stored['upstream']['host']}:"
                f"{stored['upstream']['port']} sign_in={stored['sign_in']} enabled={stored['enabled']}{custom}", source)
    return stored
