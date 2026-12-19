from fabriclib.common.errors import ValidationError
from fabriclib.dns.links.linked_zones import linked_zones
from fabriclib.dns.links.read_link import read_link
from fabriclib.dns.links.server_refused import server_refused


def check_edited_link(v, zone, addresses, port=53):
    """Purpose: a link's new servers or port checked against the settings, nothing saved (manual 1.4.1.14).
    Inputs:  v — vars.yaml's settings; zone, addresses, port — as read_link takes them.
    Returns: (the link as it would be saved, the link as it is), each {"zone", "addresses", "port"}.
    Fails:   ValidationError with the reason: read_link's, no such link, server_refused's, or nothing to change.
    Feeds:   edit_link; agent/links_check (an edit is checked when it is held, too)."""
    link = read_link(zone, addresses, port)
    old = next((e for e in linked_zones(v) if e["zone"] == link["zone"]), None)
    if old is None:
        raise ValidationError(f"{link['zone']} is not a linked zone")
    for address in link["addresses"]:
        why = server_refused(v, address)
        if why:
            raise ValidationError(f"{address} is refused: {why}")
    if old == link:
        raise ValidationError(f"nothing to change: {link['zone']} is already linked so")
    return link, old
