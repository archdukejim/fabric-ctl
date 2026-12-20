import os
import re

from fabriclib.dns.links.linked_zones import linked_zones
from fabriclib.dns_filter.common.resolver_paths import resolver_paths

FORWARD = re.compile(r'zone "([^"]+)" \{ type forward; forward only; forwarders \{ ([^}]*?) ?\}; \};')


def changed_links(v):
    """Purpose: the linked zones the deployed resolver does not forward as the settings say (manual 1.4.1.14): added,
             changed or removed since. DNS' own Apply renders the resolver for them, and the resolver forgets what
             it cached under them.
    Inputs:  v — rendered settings (linked_zones, ip_bind9, and what resolver_paths reads); the resolver's deployed
             named.conf, read before it is replaced.
    Returns: sorted list of zone names; the links themselves when no configuration is deployed yet.
    Fails:   ValidationError from linked_zones; OSError other than a missing file.
    Feeds:   dns_filter/deploy_resolver, dns/apply_dns."""
    want = {e["zone"]: " ".join(f"{a} port {e['port']};" for a in e["addresses"]) for e in linked_zones(v)}
    bind = f"{v['ip_bind9']} port 53;"
    try:
        with open(os.path.join(resolver_paths(v)["config"], "named.conf")) as f:
            have = {zone: to.strip() for zone, to in FORWARD.findall(f.read()) if to.strip() != bind}
    except FileNotFoundError:
        have = {}
    return sorted(z for z in {*want, *have} if want.get(z) != have.get(z))
