#!/usr/bin/env python3
"""S0 spike Q17 (manual 2.1.6.123.6, step 6): the pass over people who exist. Throwaway: never merged into src/.

Gives each person the sign-in suffix, but only where their userPrincipalName still has the form Samba gave it
(<name>@<AD domain>): a name an administrator set by hand is left alone, and a second run changes nothing.

    python3 - <smb.conf> <suffix> < upn-pass.py      (inside the DC, as root; prints how many names it changed)
"""
import sys

import ldb
from samba.auth import system_session
from samba.param import LoadParm
from samba.samdb import SamDB


def main(conf, suffix):
    """Purpose: set userPrincipalName to <name>@<suffix> for every person whose name is still Samba's own.
    Inputs:  conf — the DC's smb.conf; suffix — a DNS name already in the directory's list of suffixes.
    Returns: 0; prints the number of people changed.
    Fails:   ldb.LdbError if the directory refuses a search or a change.
    Feeds:   q17.sh."""
    lp = LoadParm()
    lp.load(conf)
    db = SamDB(url=lp.samdb_url(), session_info=system_session(), lp=lp)
    realm = lp.get("realm").lower()
    changed = 0
    people = db.search(base=db.domain_dn(), scope=ldb.SCOPE_SUBTREE,
                       expression="(&(objectCategory=person)(objectClass=user)(userPrincipalName=*))",
                       attrs=["sAMAccountName", "userPrincipalName"])
    for person in people:
        name = str(person["sAMAccountName"][0])
        if str(person["userPrincipalName"][0]).lower() != f"{name}@{realm}".lower():
            continue
        change = ldb.Message(person.dn)
        change["userPrincipalName"] = ldb.MessageElement(f"{name}@{suffix}", ldb.FLAG_MOD_REPLACE,
                                                         "userPrincipalName")
        db.modify(change)
        changed += 1
    print(changed)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
