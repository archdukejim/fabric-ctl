from fabriclib.common.errors import ValidationError
from fabriclib.dns.links.link_for_name import link_for_name
from fabriclib.dns.zone_name import zone_name


def refuse_linked_name(v, key, name):
    """Purpose: refuse a record at or under a linked zone (manual 1.4.1.14): the linked server answers that name, so the
             record would never be seen, and the next apply would refuse the link over it.
    Inputs:  v — settings; key — the record's zone in `dns:`; name — the record's name in it ("@" is the zone).
    Returns: None.
    Fails:   ValidationError naming the link.
    Feeds:   dns/add_record, dns/update_record."""
    zone = zone_name(v, key)
    fqdn = zone if name in ("@", "", None) else f"{name}.{zone}"
    link = link_for_name(v, fqdn)
    if link:
        raise ValidationError(f"{fqdn} is in the linked zone {link}, which another DNS server answers: add the record "
                              "there, or remove the link first")
