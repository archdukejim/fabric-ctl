import ldb

from find_client import PREFIX
import paths


def list_client_accounts(samdb):
    """Purpose: the products' clients the directory holds (manual 1.3.3.3.1), each with the groups it is in: the
             groups are how a grant reaches it.
    Inputs:  samdb — SamDB.
    Returns: list of {"name", "description", "groups": [names]}, by name.
    Fails:   ldb.LdbError from a search.
    Feeds:   client_tool (op "list")."""
    found = samdb.search(base=paths.folder_dn(samdb, "service-accounts"), scope=ldb.SCOPE_SUBTREE,
                         attrs=["sAMAccountName", "description", "memberOf"],
                         expression=f"(&(objectClass=user)(!(objectClass=computer))(sAMAccountName={PREFIX}*))")
    out = []
    for m in found:
        groups = []
        for dn in m.get("memberOf", []):
            g = samdb.search(base=str(dn), scope=ldb.SCOPE_BASE, attrs=["sAMAccountName"])
            groups += [str(g[0]["sAMAccountName"][0])] if g and g[0].get("sAMAccountName") else []
        out.append({"name": str(m["sAMAccountName"][0])[len(PREFIX):],
                    "description": str(m["description"][0]) if m.get("description") else "",
                    "groups": sorted(groups)})
    return sorted(out, key=lambda c: c["name"])
