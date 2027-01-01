"""The publisher's own list: the names of AD's zone that fabric wrote (manual 1.4.1.15.2), one entry for each in
fabric's state, `CN=<name>,CN=dns-published,CN=fabric,CN=System` (AD's own class `container`, as the sign-in
suffixes' record is kept, 2.1.6.125: nothing is added to the schema)."""
import ldb

import paths

MARK = "fabric: a name fabric published in the domain's DNS zone (manual 1.4.1.15.2)"


def _folder(samdb):
    """Purpose: where the list is kept.
    Inputs:  samdb — SamDB.
    Returns: str.
    Fails:   never.
    Feeds:   read_published, write_published."""
    return f"CN=dns-published,{paths.fabric_dn(samdb)}"


def read_published(samdb):
    """Purpose: the names the publisher wrote before.
    Inputs:  samdb — SamDB.
    Returns: set of str, lower case; empty on a domain the publisher never ran on.
    Fails:   ldb.LdbError other than no such object.
    Feeds:   publish_zone, zone_tool."""
    try:
        return {str(m["cn"][0]).lower() for m in samdb.search(base=_folder(samdb), scope=ldb.SCOPE_ONELEVEL,
                                                              attrs=["cn"])}
    except ldb.LdbError as e:
        if e.args[0] == ldb.ERR_NO_SUCH_OBJECT:
            return set()
        raise


def write_published(samdb, names):
    """Purpose: make the list exactly these names: the missing ones added, the others taken out.
    Inputs:  samdb — SamDB (as the system); names — iterable of str.
    Returns: None.
    Fails:   ldb.LdbError for a change AD refuses.
    Feeds:   publish_zone."""
    want, have = {str(n).lower() for n in names}, read_published(samdb)
    if want and not samdb.search(base=paths.fabric_dn(samdb), scope=ldb.SCOPE_ONELEVEL,
                                 expression="(cn=dns-published)", attrs=["dn"]):
        samdb.add({"dn": _folder(samdb), "objectClass": "container", "description": MARK})
    for name in sorted(want ^ have):
        dn = ldb.Dn(samdb, f"CN=x,{_folder(samdb)}")
        dn.set_component(0, "CN", name)
        if name in want:
            samdb.add({"dn": dn, "objectClass": "container", "description": MARK})
        else:
            samdb.delete(dn)
