def link_for_name(v, name):
    """Purpose: the linked zone a name is in (manual 1.4.1.14): another server answers it, so fabric must not.
    Inputs:  v — settings (`linked_zones`, checked or not: an entry that is none is passed over); name — a DNS name.
    Returns: str, the link's zone, at or above the name; "" when no link holds it.
    Fails:   never.
    Feeds:   refuse_linked_name, dns/add_zone, dns/reverse_zones, dns/zone_detail, dns/split/split_answers,
             dhcp/dhcp_reverse_zones, ipam/load_address_plan, proxy/app_name_refused, federation/accept_join."""
    name = str(name or "").strip().rstrip(".").lower()
    links = v.get("linked_zones")
    for entry in links if isinstance(links, list) else []:
        zone = str(entry.get("zone") or "").strip().rstrip(".").lower() if isinstance(entry, dict) else ""
        if zone and (name == zone or name.endswith("." + zone)):
            return zone
    return ""
