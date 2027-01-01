import ldb

from read_zone import zone_dn


def write_zone_node(samdb, zone, name, values):
    """Purpose: one name of AD's zone given exactly these records, or taken out of the zone: the publisher's one
             write (manual 1.4.1.15.2). The DC writes its own database: nothing is signed and no password is used.
    Inputs:  samdb — SamDB (as the system); zone — the zone's name; name — the node's name, relative ("@" for the
             zone itself); values — list of bytes, the packed records (dns_record.pack_record, or a record read
             and kept as it was); empty to remove the name.
    Returns: None.
    Fails:   ldb.LdbError for a change AD refuses.
    Feeds:   publish_zone."""
    dn = ldb.Dn(samdb, f"DC=x,{zone_dn(samdb, zone)}")
    dn.set_component(0, "DC", str(name))
    found = samdb.search(base=zone_dn(samdb, zone), scope=ldb.SCOPE_ONELEVEL,
                         expression=f"(&(objectClass=dnsNode)(name={ldb.binary_encode(str(name))}))", attrs=["dn"])
    if not values:
        for node in found:
            samdb.delete(node.dn)
        return
    if not found:
        samdb.add({"dn": dn, "objectClass": ["top", "dnsNode"], "dnsRecord": list(values)})
        return
    msg = ldb.Message(found[0].dn)
    msg["dnsRecord"] = ldb.MessageElement(list(values), ldb.FLAG_MOD_REPLACE, "dnsRecord")
    msg["dNSTombstoned"] = ldb.MessageElement("FALSE", ldb.FLAG_MOD_REPLACE, "dNSTombstoned")
    samdb.modify(msg)
