from fabriclib.common.load_vars import load_vars
from fabriclib.common.save_vars import save_vars
from fabriclib.common.vars_lock import vars_lock
from fabriclib.common.write_audit import write_audit
from fabriclib.dns.links.check_edited_link import check_edited_link
from fabriclib.dns.links.link_warnings import link_warnings
from fabriclib.dns.links.linked_zones import linked_zones


def edit_link(actor, zone, addresses, port=53, source="cli"):
    """Purpose: change the servers or the port of a linked zone (manual 1.4.1.14); its name stays (another name is
             another link). Run apply afterwards to publish it.
    Inputs:  actor — who asks (audit); zone — the link's zone; addresses, port — the new ones, as add_link takes them;
             source — "cli" or "web". Reads and writes vars.yaml under vars_lock.
    Returns: {"zone", "addresses", "port", "warnings": link_warnings' for it}.
    Fails:   ValidationError with the reason, and nothing changed (check_edited_link); OSError or yaml.YAMLError.
    Feeds:   agent route POST /v1/zone-links (src/agent/post_zone_links); menu/edit_zone_links."""
    with vars_lock():
        data = load_vars()
        link, old = check_edited_link(data, zone, addresses, port)
        data["linked_zones"] = [link if e["zone"] == link["zone"] else e for e in linked_zones(data)]
        save_vars(data)
    was, now = (f"servers={','.join(e['addresses'])} port={e['port']}" for e in (old, link))
    write_audit(actor, "DNS_LINK_EDIT", f"zone={link['zone']} {was} -> {now}", source)
    return {**link, "warnings": link_warnings([link], outside=source == "web")}
