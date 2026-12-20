from fabriclib.common.errors import ValidationError
from fabriclib.dns.links.read_link import read_link


def linked_zones(v):
    """Purpose: the linked zones of the settings, each made whole and checked (manual 1.4.1.14): the zones another DNS
             server answers, with its addresses and port.
    Inputs:  v — settings: `linked_zones`, a list of {zone, addresses, port} (none, or empty: no link).
    Returns: [{"zone", "addresses", "port"}] in the settings' order.
    Fails:   ValidationError: not a list of such entries, what read_link refuses, or a zone linked twice.
    Feeds:   check_links, list_links, add_link, edit_link, remove_link; dns_filter/common/filter_zones and
             dns_filter/deploy_resolver (the resolver's forward zones)."""
    given = v.get("linked_zones") or []
    if not isinstance(given, list) or not all(isinstance(e, dict) for e in given):
        raise ValidationError("linked_zones must be a list of entries, each with zone, addresses and (optional) port")
    out = []
    for entry in given:
        link = read_link(entry.get("zone"), entry.get("addresses"), entry.get("port"))
        if any(o["zone"] == link["zone"] for o in out):
            raise ValidationError(f"{link['zone']} is linked twice in linked_zones")
        out.append(link)
    return out
