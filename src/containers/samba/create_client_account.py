import secrets

import ldb

from alloc_id import alloc_id
from find_client import PREFIX, find_client
import paths

DISABLED = 0x2                          # userAccountControl: nothing signs in with a client's account
DONT_EXPIRE_PASSWORD = 0x10000


def _taken(samdb, name):
    """Purpose: what in the domain already has a client's name, so a client is never mistaken for it (manual
             1.3.3.3.1): a person, a group or one of fabric's own accounts by that name, a machine by it.
    Inputs:  samdb — SamDB; name — the client's name.
    Returns: str saying what holds it, or "".
    Fails:   ldb.LdbError from a search.
    Feeds:   create_client_account."""
    for candidate in (name, name + "$", PREFIX + name):
        found = samdb.search(base=str(samdb.domain_dn()), scope=ldb.SCOPE_SUBTREE, attrs=["objectClass"],
                             expression=f"(sAMAccountName={ldb.binary_encode(candidate)})")
        if not found:
            continue
        classes = {str(c).lower() for c in found[0].get("objectClass", [])}
        kind = "a machine" if "computer" in classes else "a group" if "group" in classes else "an account"
        if candidate == PREFIX + name:
            return f"a client {name} exists" if find_client(samdb, candidate) is not None else \
                f"the account {candidate} exists outside OU=service-accounts ({found[0].dn})"
        return f"{name} is the name of {kind} of the domain ({found[0].dn}): give the client another"
    return ""


def create_client_account(samdb, dc, name, description=""):
    """Purpose: a product's client in the directory (manual 1.3.3.3.1): the account client-<name> in the domain's
             OU=service-accounts, with a uid from the service range of the DC's own id range (2.1.6.63), a random
             password nobody is given and the account disabled, so nothing ever signs in with it. It exists to be
             put in groups, which is how a grant reaches a client, and to be found by fabric-agent's check.
    Inputs:  samdb — SamDB (system); dc — the DC's name (dc-NNNN), whose range the uid comes from; name — the
             client's name, already checked as one; description — str, optional.
    Returns: {"account": "client-<name>", "uid": int}.
    Fails:   ValueError naming what already has the name, or from alloc_id (the service range full); ldb.LdbError for
             a change AD refuses (a read-only DC).
    Feeds:   client_tool (op "add")."""
    taken = _taken(samdb, name)
    if taken:
        raise ValueError(taken)
    account = PREFIX + name
    services = paths.relative(samdb, paths.folder_dn(samdb, "service-accounts"))
    samdb.newuser(account, secrets.token_urlsafe(32) + "aA1!", userou=services,
                  force_password_change_at_next_login_req=False, description=description or None)
    entry = find_client(samdb, account)
    number = alloc_id(samdb, dc, "service")
    users = samdb.search(base=str(samdb.domain_dn()), scope=ldb.SCOPE_SUBTREE, attrs=["gidNumber"],
                         expression=f"(objectSid={samdb.get_domain_sid()}-513)")
    change = {"dn": str(entry.dn), "uidNumber": str(number), "loginShell": "/usr/sbin/nologin"}
    if users and users[0].get("gidNumber"):
        change["gidNumber"] = str(users[0]["gidNumber"][0])
    uac = samdb.search(base=str(entry.dn), scope=ldb.SCOPE_BASE, attrs=["userAccountControl"])
    change["userAccountControl"] = str(int(str(uac[0]["userAccountControl"][0])) | DISABLED | DONT_EXPIRE_PASSWORD)
    samdb.modify(ldb.Message.from_dict(samdb, change, ldb.FLAG_MOD_REPLACE))
    return {"account": account, "uid": number}
