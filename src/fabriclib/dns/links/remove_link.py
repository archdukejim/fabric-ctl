from fabriclib.common.errors import ValidationError
from fabriclib.common.load_vars import load_vars
from fabriclib.common.save_vars import save_vars
from fabriclib.common.vars_lock import vars_lock
from fabriclib.common.write_audit import write_audit
from fabriclib.dns.links.linked_zones import linked_zones


def remove_link(actor, zone, source="cli"):
    """Purpose: stop asking another server for a zone (manual 1.4.1.14): its names are then this fabric's to answer, or
             the internet's. Run apply afterwards to publish it.
    Inputs:  actor — who asks (audit); zone — the linked zone's name; source — "cli" or "web". Reads and writes
             vars.yaml under vars_lock.
    Returns: {"zone", "addresses", "port"}: the link as it was.
    Fails:   ValidationError when it is not a linked zone, and nothing changed; OSError or yaml.YAMLError.
    Feeds:   agent route POST /v1/zone-links/<zone>/delete (src/agent/post_zone_links); menu/edit_zone_links;
             dns/links/run_zone_link_command (`fabricctl zone-link remove`)."""
    name = str(zone or "").strip().rstrip(".").lower()
    with vars_lock():
        data = load_vars()
        links = linked_zones(data)
        old = next((e for e in links if e["zone"] == name), None)
        if old is None:
            raise ValidationError(f"{name or 'the name'!r} is not a linked zone")
        data["linked_zones"] = [e for e in links if e["zone"] != name]
        save_vars(data)
    write_audit(actor, "DNS_LINK_REMOVE", f"zone={name} servers={','.join(old['addresses'])} port={old['port']}",
                source)
    return old
