from fabriclib.common.errors import ValidationError
from fabriclib.common.paths import FEDERATION_FILE
from fabriclib.dns.links.link_refused import link_refused
from fabriclib.dns.links.linked_zones import linked_zones
from fabriclib.dns.links.links_need_filter import links_need_filter
from fabriclib.dns.links.served_zones import served_zones
from fabriclib.dns.links.server_refused import server_refused
from fabriclib.system.host_networks import host_networks


def check_links(v, federation_file=FEDERATION_FILE):
    """Purpose: the settings' linked zones checked at every render, as adding one checks them (manual 1.4.1.14), so a
             vars file written by hand, or a zone, record or site added beside a link, is refused the same way.
    Inputs:  v — rendered settings, changed in place: `linked_zones` as linked_zones returns them; federation_file —
             the federation registry's path.
    Returns: None.
    Fails:   ValidationError naming the link and why (linked_zones, server_refused, link_refused, links_need_filter).
             Not refused here: a reverse zone fabric would generate (the link wins), a public name (the file says it).
    Feeds:   deploy/check_rendered."""
    links = v["linked_zones"] = linked_zones(v)
    if not links:
        return
    links_need_filter(v)
    served, networks = served_zones(v, federation_file), host_networks()
    for i, link in enumerate(links):
        for address in link["addresses"]:
            why = server_refused(v, address, networks)
            if why:
                raise ValidationError(f"linked zone {link['zone']}: {address} is refused: {why}")
        why = link_refused(v, link["zone"], [o["zone"] for o in links[:i]], served=served)
        if why:
            raise ValidationError(f"linked zone {link['zone']} is refused: {why}")
