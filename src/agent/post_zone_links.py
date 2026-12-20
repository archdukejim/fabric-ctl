from agent.read_text import read_text
from agent.route_not_found import RouteNotFound
from fabriclib.dns.links.add_link import add_link
from fabriclib.dns.links.edit_link import edit_link
from fabriclib.dns.links.remove_link import remove_link


def post_zone_links(route, actor, data):
    """Purpose: The zones another DNS server answers (manual 1.4.1.14): POST /v1/zone-links (a link added, or its
             servers changed) and /v1/zone-links/<zone>/delete.
    Inputs:  route — segments after /v1/; actor — the verified user; data — the body: zone, addresses (text: one or two
             IPv4 addresses), port (text, "" is 53), hide_public (on: a public name is hidden on purpose), edit (on:
             the zone is linked already and its servers change).
    Returns: the link, with "warning" when a server of it does not answer for the zone (link_warnings); {} for a
             removal.
    Fails:   ValidationError for a field that is not text or what fabriclib refuses (-> 400); RouteNotFound for another
             route.
    Feeds:   agent/post_route.py."""
    on = (True, "on", "true", "1")
    if route == ["zone-links"]:
        zone, addresses, port = (read_text(data, k) for k in ("zone", "addresses", "port"))
        if data.get("edit") in on:
            link = edit_link(actor, zone, addresses, port, source="web")
        else:
            link = add_link(actor, zone, addresses, port, hide_public=data.get("hide_public") in on, source="web")
        warnings = link.pop("warnings")
        return {**link, "warning": "warning: " + "; ".join(warnings)} if warnings else link
    if len(route) == 3 and route[0] == "zone-links" and route[2] == "delete":
        remove_link(actor, route[1], source="web")
        return {}
    raise RouteNotFound()
