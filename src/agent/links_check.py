from agent.read_text import read_text
from fabriclib.dns.links.check_edited_link import check_edited_link
from fabriclib.dns.links.check_new_link import check_new_link


def links_check(v, route, body):
    """Purpose: A linked zone's add or change checked against the settings when it is held and again at Apply (manual
             1.4.1.14): a refused one is never held.
    Inputs:  v — vars (load_vars()); route — the change's segments after /v1/; body — its body (post_zone_links').
    Returns: None.
    Fails:   ValidationError with fabriclib's reason.
    Feeds:   agent/post_pending (PENDING's check)."""
    if route != ["zone-links"]:
        return None
    zone, addresses, port = (read_text(body, k) for k in ("zone", "addresses", "port"))
    if body.get("edit") in (True, "on", "true", "1"):
        check_edited_link(v, zone, addresses, port)
    else:
        check_new_link(v, zone, addresses, port, body.get("hide_public") in (True, "on", "true", "1"))
    return None
