from fabriclib.common.paths import FEDERATION_FILE
from fabriclib.dns.links.closest_zone import closest_zone
from fabriclib.dns.links.served_zones import served_zones


def link_delegations(v, federation_file=FEDERATION_FILE):
    """Purpose: the linked zones each of fabric's zones hands out (manual 1.4.1.14): an NS record and its glue, so a
             resolver that asks BIND itself is sent to the linked server.
    Inputs:  v — rendered settings after check_links; federation_file — the federation registry's path.
    Returns: {parent zone: [{"zone", "label" (its name inside the parent), "addresses"}]}. Left out: a link with no
             parent here (closest_zone), and one on another port than 53, which no delegation can name.
    Fails:   yaml.YAMLError or OSError reading the registry.
    Feeds:   deploy/check_rendered (bind9/data/zone.j2)."""
    out = {}
    links = [e for e in v.get("linked_zones") or [] if e["port"] == 53]
    served = served_zones(v, federation_file) if links else {}
    for link in links:
        parent = closest_zone(v, link["zone"], served)
        if parent:
            out.setdefault(parent, []).append({"zone": link["zone"], "label": link["zone"][:-len(parent) - 1],
                                               "addresses": link["addresses"]})
    return out
