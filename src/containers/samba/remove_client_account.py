from find_client import PREFIX, find_client


def remove_client_account(samdb, name):
    """Purpose: a product's client taken out of the directory (manual 1.3.3.3.4): its account deleted, and with it
             its place in every group, so no grant reaches it and fabric-agent refuses its next call, whatever token
             it still holds.
    Inputs:  samdb — SamDB (system); name — the client's name.
    Returns: {"removed": bool} — False when the directory had no such client.
    Fails:   ldb.LdbError for a change AD refuses (a read-only DC).
    Feeds:   client_tool (op "remove")."""
    found = find_client(samdb, PREFIX + name)
    if found is None:
        return {"removed": False}
    samdb.delete(found.dn)
    return {"removed": True}
