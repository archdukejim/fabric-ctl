import ldb

import paths

PREFIX = "client-"          # a client's account: client-<name>, apart from fabric's own (fabric-…) and from people
ACTOR = "client:"           # how fabric-agent names a client that calls it; no account's name holds a colon


def find_client(samdb, account):
    """Purpose: a product's client by its account (manual 1.3.3.3.1): a user named client-<name> in the domain's
             OU=service-accounts, nowhere else, so an account a person made elsewhere with such a name is never one.
    Inputs:  samdb — SamDB; account — the account's name (client-<name>).
    Returns: ldb.Message (dn, description, memberOf, whenCreated), or None.
    Fails:   ldb.LdbError from the search.
    Feeds:   authorize_action, grants_tool (op "client"), create_client_account, remove_client_account."""
    if not account.lower().startswith(PREFIX) or len(account) == len(PREFIX):
        return None
    found = samdb.search(base=paths.folder_dn(samdb, "service-accounts"), scope=ldb.SCOPE_SUBTREE,
                         attrs=["description", "memberOf", "whenCreated", "sAMAccountName"],
                         expression=f"(&(objectClass=user)(!(objectClass=computer))"
                                    f"(sAMAccountName={ldb.binary_encode(account)}))")
    return found[0] if found else None
