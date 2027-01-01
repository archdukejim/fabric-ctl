import ldb

from dns_record import unpack_record


def zone_dn(samdb, zone):
    """Purpose: where AD keeps a domain's own DNS zone.
    Inputs:  samdb — SamDB; zone — the zone's name (the AD domain's).
    Returns: str.
    Fails:   never.
    Feeds:   read_zone, write_zone_node."""
    return f"DC={zone},CN=MicrosoftDNS,DC=DomainDnsZones,{samdb.domain_dn()}"


def read_zone(samdb, zone):
    """Purpose: every live record of AD's zone for the domain, as the publisher compares them (manual 1.4.1.15.2).
             A node AD has tombstoned, or one with no record left, is not a name the zone holds.
    Inputs:  samdb — SamDB; zone — the zone's name.
    Returns: dict, name (lower case, relative to the zone, "@" for the zone itself) -> list of
             (type, value, raw bytes).
    Fails:   ldb.LdbError from the search (no such object when the domain has no such zone).
    Feeds:   publish_zone, zone_tool."""
    held = {}
    for node in samdb.search(base=zone_dn(samdb, zone), scope=ldb.SCOPE_ONELEVEL, expression="(objectClass=dnsNode)",
                             attrs=["name", "dnsRecord", "dNSTombstoned"]):
        if str(node.get("dNSTombstoned", ["FALSE"])[0]).upper() == "TRUE":
            continue
        records = []
        for raw in node.get("dnsRecord", []):
            record = unpack_record(bytes(raw))
            if record is not None:
                records.append((record[0], record[1], bytes(raw)))
        if records:
            held[str(node["name"][0]).lower()] = records
    return held
