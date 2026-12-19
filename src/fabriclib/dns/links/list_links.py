from fabriclib.dns.links.closest_zone import closest_zone
from fabriclib.dns.links.linked_zones import linked_zones
from fabriclib.dns.links.served_zones import served_zones


def list_links(v):
    """Purpose: the linked zones as shown (manual 1.4.1.14): each with its servers and who can resolve it.
    Inputs:  v — settings (vars.yaml).
    Returns: [{"zone", "addresses", "port", "parent" (the zone of fabric's it is delegated from, or ""), "note" (why
             only fabric's own clients resolve it: another port, or no zone here above it; "" for one delegated)}], in
             the settings' order.
    Fails:   ValidationError from linked_zones; OSError or yaml.YAMLError reading the federation registry.
    Feeds:   agent route GET /v1/zone-links; menu/edit_zone_links; dns/links/run_zone_link_command."""
    links = linked_zones(v)
    served = served_zones(v) if links else {}
    out = []
    for link in links:
        parent = closest_zone(v, link["zone"], served) if link["port"] == 53 else ""
        note = ""
        if link["port"] != 53:
            note = "only clients of this fabric resolve it: other resolvers follow a delegation on port 53 only"
        elif not parent:
            note = "only clients of this fabric resolve it: no zone of this fabric above it hands it out"
        out.append({**link, "parent": parent, "note": note})
    return out
