from fabriclib.common.paths import FEDERATION_FILE
from fabriclib.dns.zone_name import zone_name
from fabriclib.federation.common.load_registry import load_registry


def served_zones(v, federation_file=FEDERATION_FILE):
    """Purpose: the zones this fabric answers, with what each is, so a link at or above one is refused naming it
             (manual 1.4.1.14). The reverse zones it generates are generated_reverse_zones'.
    Inputs:  v — settings (domain, org_domain, dhcp.ddns_subdomain, ad_domain, dns); federation_file — the federation
             registry's path (the sites under this one, and the one above).
    Returns: {zone: {"what": a phrase after "it is", "kind": "own" (the site's domain and the zones in `dns:`), "live"
             (DHCP's and the Windows domain's: names written in them at run time) or "site" (the organisation's and
             the federated sites')}}.
    Fails:   yaml.YAMLError or OSError reading the registry.
    Feeds:   check_links, link_refused, closest_zone, link_delegations, list_links."""
    domain = str(v.get("domain") or "").lower()
    out = {}

    def add(name, what, kind):
        name = str(name or "").strip().rstrip(".").lower()
        if name:
            out.setdefault(name, {"what": what, "kind": kind})

    add(domain, "the site's own domain", "own")
    add(f"{(v.get('dhcp') or {}).get('ddns_subdomain') or 'dhcp'}.{domain}", "the zone DHCP registers names in", "live")
    add(v.get("ad_domain"), "the Windows domain's zone", "live")
    for key in v.get("dns") or {}:
        add(zone_name(v, key), "a zone of this fabric", "own")
    registry = load_registry(federation_file)
    for site in registry["sites"].values():
        add(site.get("domain"), "another site's zone (federation)", "site")
    add((registry["upstream"] or {}).get("domain"), "another site's zone (federation)", "site")
    add(v.get("org_domain"), "the organisation's domain", "site")
    return out
