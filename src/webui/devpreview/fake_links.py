from webui.devpreview.fabric_rules import ValidationError

try:                                       # fabriclib's own checks, from a checkout (as fabric_rules)
    from fabriclib.dns.links.check_edited_link import check_edited_link
    from fabriclib.dns.links.check_new_link import check_new_link
    from fabriclib.dns.links.list_links import list_links
except ImportError:
    check_edited_link = check_new_link = list_links = None


def _settings(state):
    """Purpose: The sample zones and links as settings, for fabriclib's checks.
    Inputs:  state — DevState.
    Returns: dict (domain, dns with the sample records' names, linked_zones).
    Fails:   never.
    Feeds:   links_check, fake_links, links_read."""
    zones = state.data["zones"]
    dns = {}
    for key, zone in zones.items():
        for rtype, name, _ in zone["records"]:
            dns.setdefault(key, {}).setdefault(rtype, []).append({"name": name})
    return {"domain": zones["dynamic_zone_var"]["name"], "dns": dns, "linked_zones": state.data["links"],
            "host_ip": "192.168.1.53", "fabric_subnet": "10.255.0.0/24"}


def links_read(state):
    """Purpose: The fake agent's GET /v1/zone-links: the sample links, each with who resolves it.
    Inputs:  state — DevState.
    Returns: fabriclib's list_links rows.
    Fails:   never (without fabriclib: the rows with no parent and no note).
    Feeds:   fake_reads."""
    if list_links is None:
        return [{**e, "parent": "", "note": ""} for e in state.data["links"]]
    return list_links(_settings(state))


def links_check(state, body):
    """Purpose: A link's add or change checked by fabriclib, as the agent checks it when it is held (1.4.1.14).
    Inputs:  state — DevState; body — the change's body.
    Returns: the link as it would be saved.
    Fails:   ValidationError with fabriclib's reason, or that the image's preview has no fabriclib.
    Feeds:   fake_pending (the store's check), fake_links."""
    if check_new_link is None:
        raise ValidationError("the dev preview from the image has no fabriclib; run it from a checkout")
    v, given = _settings(state), (body.get("zone", ""), body.get("addresses", ""), body.get("port", ""))
    if body.get("edit"):
        return check_edited_link(v, *given)[0]
    return check_new_link(v, *given, hide_public=bool(body.get("hide_public")))


def fake_links(state, who, route, body):
    """Purpose: The fake agent's linked zones: add, change, remove, in memory; a server ending in .9 is
             said not to answer.
    Inputs:  state — DevState; who — the preview's person (unused); route — segments after /v1/; body — dict.
    Returns: the agent's answer, or None for another route.
    Fails:   ValidationError as fabriclib refuses.
    Feeds:   fake_agent."""
    if route == ["zone-links"]:
        link = links_check(state, body)
        state.data["links"] = [e for e in state.data["links"] if e["zone"] != link["zone"]] + [dict(link)]
        state.log("DNS_LINK_EDIT" if body.get("edit") else "DNS_LINK_ADD", f"zone={link['zone']} (in memory)")
        down = [a for a in link["addresses"] if a.endswith(".9")]
        if down:
            link["warning"] = f"warning: {link['zone']}: no answer from {down[0]} (dev preview)"
        return link
    if len(route) == 3 and route[0] == "zone-links" and route[2] == "delete":
        if not any(e["zone"] == route[1] for e in state.data["links"]):
            raise ValidationError(f"{route[1]!r} is not a linked zone")
        state.data["links"] = [e for e in state.data["links"] if e["zone"] != route[1]]
        state.log("DNS_LINK_REMOVE", f"zone={route[1]} (in memory)")
        return {}
    return None
