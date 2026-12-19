from fabriclib.dns.common.is_public_name import is_public_name
from fabriclib.dns.links.names_under import names_under
from fabriclib.dns.links.served_zones import served_zones
from fabriclib.dns.split.zone_networks import ALL, zone_networks
from fabriclib.dns.zone_name import zone_name

REVERSE = (".in-addr.arpa", ".ip6.arpa")


def _mapped_above(v, zone):
    """Purpose: a zone above the link that answers some networks only (1.4.1.13): it would hide the link from the rest.
    Inputs:  v — settings; zone — the link's zone.
    Returns: str, the mapped zone's name, or "".
    Fails:   never.
    Feeds:   link_refused."""
    for key, recs in (v.get("dns") or {}).items():
        name = zone_name(v, key).lower()
        if isinstance(recs, dict) and zone.endswith("." + name) and zone_networks(recs) != ALL:
            return name
    return ""


def link_refused(v, zone, others=(), hide_public=True, generated=(), served=None):
    """Purpose: why a zone cannot be linked beside what the settings already answer (manual 1.4.1.14), if it cannot.
    Inputs:  v — settings; zone — the link's zone (read_link's); others — the other links' zones; hide_public — True
             when the owner ticked that the name hides the real one on the internet (a vars file that links a public
             name says so itself); generated — the reverse zones fabric generates now (checked when a link is made:
             later the link wins); served — served_zones' answer (default: read now).
    Returns: the reason (str), or "" when the zone may be linked.
    Fails:   yaml.YAMLError or OSError reading the federation registry.
    Feeds:   check_links, check_new_link."""
    served = served_zones(v) if served is None else served
    served = {**served, **{z: {"what": "a reverse zone this fabric generates", "kind": "reverse"} for z in generated}}
    if zone in served:
        return f"it is {served[zone]['what']}"
    for other in others:
        if other == zone:
            return "it is already linked"
        if zone.endswith("." + other) or other.endswith("." + zone):
            return f"it is {'under' if zone.endswith('.' + other) else 'above'} {other}, which is linked already"
    for name, s in served.items():
        if name.endswith("." + zone):
            return f"it is above {name}, {s['what']}"
        if zone.endswith("." + name) and (s["kind"] == "live" or zone.endswith(REVERSE)):
            return f"it is under {name}, {s['what']}, which answers every name in it"
    hidden = names_under(v, zone)
    if hidden:
        shown = ", ".join(hidden[:5]) + (f" and {len(hidden) - 5} more" if len(hidden) > 5 else "")
        return f"this fabric has records at or under it, which the link would hide: {shown}. Remove them first"
    mapped = _mapped_above(v, zone)
    if mapped:
        return (f"{mapped} above it answers some networks only, which would hide it from the others: let {mapped} "
                "answer every network first")
    if is_public_name(zone) and not zone.endswith(REVERSE) and not hide_public \
            and not any(zone.endswith("." + name) for name in served):
        return ("it is under a public top-level domain: every client of this site would get the linked server's "
                "answers instead of the real ones. Tick 'Hide the public name' to link it anyway")
    return ""
