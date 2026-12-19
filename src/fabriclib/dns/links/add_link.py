from fabriclib.common.load_vars import load_vars
from fabriclib.common.save_vars import save_vars
from fabriclib.common.vars_lock import vars_lock
from fabriclib.common.write_audit import write_audit
from fabriclib.dns.links.check_new_link import check_new_link
from fabriclib.dns.links.link_warnings import link_warnings
from fabriclib.dns.links.linked_zones import linked_zones


def add_link(actor, zone, addresses, port=53, hide_public=False, source="cli"):
    """Purpose: link a zone (decision 2.1.4.19, manual 1.4.1.14): every name at or under it is asked of another DNS
             server. Run apply afterwards to publish it.
    Inputs:  actor — who asks (audit); zone — its name; addresses — one or two IPv4 addresses (a list, or text with
             commas or spaces between); port — default 53; hide_public — True when the owner ticked that the name
             hides the real one on the internet; source — "cli" or "web". Reads and writes vars.yaml under vars_lock.
    Returns: {"zone", "addresses", "port", "warnings": link_warnings' for it}.
    Fails:   ValidationError with the reason, and nothing changed (check_new_link); OSError or yaml.YAMLError from the
             vars file, the federation registry or the audit log.
    Feeds:   agent route POST /v1/zone-links (src/agent/post_zone_links); menu/edit_zone_links;
             dns/links/run_zone_link_command (`fabricctl zone-link add`)."""
    with vars_lock():
        data = load_vars()
        link = check_new_link(data, zone, addresses, port, hide_public)
        data["linked_zones"] = [*linked_zones(data), link]
        save_vars(data)
    write_audit(actor, "DNS_LINK_ADD", f"zone={link['zone']} servers={','.join(link['addresses'])} port={link['port']}",
                source)
    return {**link, "warnings": link_warnings([link], outside=source == "web")}
