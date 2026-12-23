import ldb

from directory_scope import find_people
from signin_name import signin_name


def ensure_signin_suffixes(samdb, ad_domain, suffix="", extras=(), retired=()):
    """Purpose: the domain's sign-in suffixes and people's long names (manual 1.6.3.21): the list on
             `CN=Partitions,CN=Configuration` (`uPNSuffixes`, which Windows' own tools read), and the pass over
             people that sets `userPrincipalName` to `<short name>@<suffix>` where the name is still one fabric or
             Samba gave (signin_name). A suffix leaving the list has its people moved first, so
             nobody is left on a suffix the domain no longer accepts. It acts only when a suffix is set or one of
             fabric's is retired: with neither, nothing is read or written, so an install that never set one is
             untouched. A suffix in the list that fabric never had (an administrator's, set with Windows' tools) is
             kept.
    Inputs:  samdb — SamDB (as the system); ad_domain — str, the AD domain; suffix — str, the suffix people get
             ("" for none); extras — the other suffixes the domain accepts; retired — suffixes fabric once had and
             has no longer: taken off the list, their people moved to the suffix, or to Samba's own form
             (`<short name>@<ad_domain>`) when there is none.
    Returns: list of str, what changed (empty on a second run), with one line naming the people whose long name
             was set by hand and left alone, when there are any and something else changed.
    Fails:   ldb.LdbError from a search or a write.
    Feeds:   converge (the root site only)."""
    wanted = []
    for name in [suffix, *extras]:
        low = str(name or "").strip().lower()
        if low and low not in wanted:
            wanted.append(low)
    gone = {str(x or "").strip().lower() for x in retired if str(x or "").strip()} - set(wanted)
    if not wanted and not gone:
        return []
    partitions = ldb.Dn(samdb, f"CN=Partitions,{samdb.get_config_basedn()}")
    found = samdb.search(base=partitions, scope=ldb.SCOPE_BASE, attrs=["uPNSuffixes"])
    current = [str(v) for v in found[0].get("uPNSuffixes", [])] if found else []
    kept = [c for c in current if c.lower() not in wanted and c.lower() not in gone]      # never fabric's
    listed = wanted + kept
    changed = []

    def write_list():
        if [c.lower() for c in current] == [x.lower() for x in listed]:
            return
        msg = ldb.Message(partitions)
        msg["uPNSuffixes"] = ldb.MessageElement(listed, ldb.FLAG_MOD_REPLACE, "uPNSuffixes")
        samdb.modify(msg)
        changed.append("sign-in suffixes: " + (", ".join(listed) if listed else "none"))

    def pass_over_people():
        moved, by_hand = [], []
        for person in find_people(samdb, attrs=["sAMAccountName", "userPrincipalName"]):
            short = str(person["sAMAccountName"][0])
            now = str(person["userPrincipalName"][0]) if "userPrincipalName" in person else ""
            action, name = signin_name(short, now, suffix, ad_domain, extras, gone)
            if action == "hand":
                by_hand.append(f"{short} ({now})")
            elif action == "set":
                msg = ldb.Message(person.dn)
                msg["userPrincipalName"] = ldb.MessageElement(name, ldb.FLAG_MOD_REPLACE, "userPrincipalName")
                samdb.modify(msg)
                moved.append(short)
        if moved:
            target = str(suffix or "").strip().lower() or str(ad_domain).lower()
            changed.append(f"long names set to <name>@{target}: {', '.join(sorted(moved))}")
        return by_hand

    if gone:                       # people leave a suffix before it leaves the list
        by_hand = pass_over_people()
        write_list()
    else:
        write_list()
        by_hand = pass_over_people()
    if changed and by_hand:
        changed.append("long names set by hand, left as they are: " + ", ".join(sorted(by_hand)))
    return changed
