from fabriclib.common.errors import ValidationError
from fabriclib.dns.links.generated_reverse_zones import generated_reverse_zones
from fabriclib.dns.links.link_refused import link_refused
from fabriclib.dns.links.linked_zones import linked_zones
from fabriclib.dns.links.links_need_filter import links_need_filter
from fabriclib.dns.links.read_link import read_link
from fabriclib.dns.links.server_refused import server_refused


def check_new_link(v, zone, addresses, port=53, hide_public=False):
    """Purpose: a new link checked against the settings, nothing saved (manual 1.4.1.14).
    Inputs:  v — vars.yaml's settings; zone, addresses, port — as read_link takes them; hide_public — True when the
             owner ticked that the name hides the real one on the internet.
    Returns: {"zone", "addresses", "port"} as it would be saved.
    Fails:   ValidationError with the reason: read_link's, server_refused's, link_refused's, or the DNS filter off;
             OSError or yaml.YAMLError reading the federation registry or the plan's copy.
    Feeds:   add_link; agent/links_check (a link is checked when it is held, too)."""
    link = read_link(zone, addresses, port)
    links_need_filter({**v, "linked_zones": [link]})
    for address in link["addresses"]:
        why = server_refused(v, address)
        if why:
            raise ValidationError(f"{address} is refused: {why}")
    why = link_refused(v, link["zone"], [e["zone"] for e in linked_zones(v)], hide_public=hide_public,
                       generated=generated_reverse_zones(v) if link["zone"].endswith(".arpa") else ())
    if why:
        raise ValidationError(f"{link['zone']} is refused: {why}")
    return link
