import re

from fabriclib.dns.common.own_names import own_names
from fabriclib.dns.links.link_for_name import link_for_name

LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
# names fabric's other services answer at, by the setting that holds the full name
SERVICE_KEYS = ("hostname_nginx", "hostname_bind9", "hostname_stepca", "hostname_landing", "hostname_keycloak",
                "hostname_mgr", "hostname_openbao", "hostname_radius", "hostname_ntp", "hostname_federation",
                "hostname_dc")


def app_name_refused(name, v, others=()):
    """Purpose: what a proxied app's name collides with (manual 1.8.10.10 step 1, 1.2.13; global Rule 9): it is one
             label of the site's zone, and never the host's name, one of fabric's own names or its services', a
             linked zone's (1.4.1.14), or another app's. (Cockpit's name, 1.8.7, joins these when Cockpit is built.)
    Inputs:  name — the app's name as given; v — the settings (domain, hostname, cname_*, hostname_*); others — the
             other apps' names.
    Returns: str, why it is refused; "" when it is free. An admin's own record of the name is checked where a person
             adds the app (proxy/add_app), not here.
    Fails:   never.
    Feeds:   proxy/normalize_proxied_apps."""
    name = str(name or "").strip().lower()
    if not LABEL.match(name):
        return (f"{name!r} is not a name in the site's zone: one label of letters, digits and hyphens, at most 63 "
                "characters, not starting or ending with a hyphen")
    domain = str(v.get("domain") or "").strip().lower().rstrip(".")
    fqdn = f"{name}.{domain}"
    if name == str(v.get("hostname") or "").strip().lower():
        return f"{name} is this host's own name"
    for (rtype, own), (_, service, setting) in own_names({**v, "proxied_apps": []}).items():   # fabric's, not apps'
        if str(own).lower() == name:
            return f"{name} is fabric's name for {service} ({setting})"
    for key in SERVICE_KEYS:
        if str(v.get(key) or "").strip().lower().rstrip(".") == fqdn:
            return f"{fqdn} is fabric's name for one of its services ({key})"
    if name in ("ns", "filter"):
        return f"{name} is kept for fabric's own use"
    if link_for_name(v, fqdn):
        return f"{fqdn} is a linked zone, which another DNS server answers"
    if name in {str(o).strip().lower() for o in others}:
        return f"{name} is already another app's name"
    return ""
