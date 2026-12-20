from fabriclib.common.errors import ValidationError
from fabriclib.dns.split.split_checks import filter_on


def links_need_filter(v, dns_filter=None):
    """Purpose: refuse a linked zone with the DNS filter off (manual 1.4.1.14): only the filter's resolver sends clients
             to the other server; with the filter off they ask BIND, which answers for its own zones alone.
    Inputs:  v — settings (linked_zones, dns_filter); dns_filter — the filter's setting to check against (default: v's,
             "bind" when unset), so a change can be checked before it is saved.
    Returns: None.
    Fails:   ValidationError naming the linked zones, when the filter is not bind and a zone is linked.
    Feeds:   settings/plan_settings (the filter turned off), check_links (every apply), check_new_link."""
    links = v.get("linked_zones")
    names = [str(e.get("zone")) for e in links if isinstance(e, dict)] if isinstance(links, list) else []
    if names and not filter_on(v, dns_filter):
        shown = ", ".join(names[:5]) + (f" and {len(names) - 5} more" if len(names) > 5 else "")
        raise ValidationError("a linked zone needs the DNS filter on: its resolver is what asks the other server "
                              f"(1.4.1.14); linked: {shown}")
