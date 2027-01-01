from fabriclib.common.errors import ValidationError
from fabriclib.dns.ad_zone.wanted_records import wanted_records
from fabriclib.dns.ad_zone.zone_request import zone_request
from fabriclib.dns.links.link_delegations import link_delegations

# at the domain's own name these are the DC's, never fabric's to compare (zone_publish_plan's APEX_KEPT)
APEX_KEPT = ("A", "AAAA", "NS", "SOA", "CNAME")


def ad_zone_status(v, request=zone_request, context=None):
    """Purpose: in same-domain mode, whether the domain's zone in the directory holds every record the settings
             have, as they have it (manual 1.4.1.15.3): what the zone page and the zone editor show where apart
             mode compares BIND's serial with the zone file's. Names the directory holds beyond the settings'
             (the address plan's, published at an apply) are not counted against it.
    Inputs:  v — the settings (domain, ad_domain, dns, host_ip, dhcp, install_kea), as saved or rendered;
             request — the call to the DC (tests give their own); context — the render's context
             (link_delegations), or None to read the linked zones here.
    Returns: (state, message): "in_sync", "out_of_sync" (names the settings have that the directory lacks or
             holds otherwise, counted and the first few named) or "unreachable" (the DC does not answer).
    Fails:   never (a DC that refuses reads as unreachable, with what it said).
    Feeds:   dns/zone_detail (the zone page), menu/edit_dns_zone (the zone editor's header)."""
    if context is None:
        try:
            context = {"link_delegations": link_delegations(v)}
        except (ValidationError, OSError):
            context = {}
    try:
        held = request({"op": "status"})["records"]
    except ValidationError as e:
        return "unreachable", f"the directory did not answer ({e})"
    waiting = []
    for name, wanted in sorted(wanted_records(v, context).items()):
        have = {tuple(r) for r in held.get(name, [])}
        want = {tuple(r) for r in wanted}
        if name == "@":
            have = {r for r in have if r[0] not in APEX_KEPT}
            want = {r for r in want if r[0] not in APEX_KEPT}
        if have != want:
            waiting.append(name)
    if waiting:
        shown = ", ".join(waiting[:5]) + (f" and {len(waiting) - 5} more" if len(waiting) > 5 else "")
        return "out_of_sync", (f"out of sync ({len(waiting)} name{'s' if len(waiting) > 1 else ''} not in the "
                               f"directory as set: {shown}; apply to publish)")
    return "in_sync", f"in sync ({len(held)} name{'s' if len(held) != 1 else ''} of fabric's in the directory)"
