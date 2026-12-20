from fabriclib.dns.links.served_zones import served_zones


def closest_zone(v, name, served=None):
    """Purpose: the zone a linked zone is delegated from (manual 1.4.1.14): the closest one above it that this fabric
             answers, when that is a forward zone in `dns:`.
    Inputs:  v — settings; name — the linked zone; served — served_zones' answer (default: read now).
    Returns: str, the parent zone; "" when none is above it here, or the closest is another site's (it is that site's
             to delegate, and only this fabric's clients are sent to the link).
    Fails:   yaml.YAMLError or OSError reading the registry.
    Feeds:   link_delegations, list_links."""
    served = served_zones(v) if served is None else served
    best = max((z for z in served if name.endswith("." + z)), key=len, default="")
    return best if best and served[best]["kind"] == "own" and not best.endswith((".in-addr.arpa", ".ip6.arpa")) else ""
