import ldb

import paths
from directory_scope import find_people
from signin_name import signin_name

MARK = "fabric: a sign-in suffix fabric put on the domain's list (manual 1.6.3.21)"


def ensure_signin_suffixes(samdb, ad_domain, suffix="", extras=()):
    """Purpose: the domain's sign-in suffixes and people's long names (manual 1.6.3.21): the list on
             `CN=Partitions,CN=Configuration` (`uPNSuffixes`, which Windows' own tools read), and the pass over
             people that sets `userPrincipalName` to `<short name>@<suffix>` where the name is still one fabric or
             Samba gave (signin_name). fabric keeps a record of each suffix it listed, in its own state
             (`CN=<suffix>,CN=signin-suffixes,CN=fabric,CN=System`): a suffix in that record and no
             longer set is taken off the domain's list, its people moved first, however it left the settings (the
             command, or a line deleted from the file by hand). A suffix on the list that is not in the record (an
             administrator's, set with Windows' tools) is never fabric's to remove. With no suffix set and no
             record, nothing is written: an install that never set one is untouched.
    Inputs:  samdb — SamDB (as the system); ad_domain — str, the AD domain; suffix — str, the suffix people get
             ("" for none); extras — the other suffixes the domain accepts.
    Returns: list of str, what changed (empty on a second run), with one line naming the people whose long name
             was set by hand and left alone, when there are any and something else changed.
    Fails:   ldb.LdbError from a search or a write.
    Feeds:   converge (the root site only)."""
    wanted = []
    for name in [suffix, *extras]:
        low = str(name or "").strip().lower()
        if low and low not in wanted:
            wanted.append(low)
    record = paths.signin_suffixes_dn(samdb)
    try:
        owned = {str(m["cn"][0]).lower() for m in samdb.search(base=record, scope=ldb.SCOPE_ONELEVEL, attrs=["cn"])}
        have_record = True
    except ldb.LdbError as e:
        if e.args[0] != ldb.ERR_NO_SUCH_OBJECT:
            raise
        owned, have_record = set(), False
    gone = owned - set(wanted)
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
        flag = ldb.FLAG_MOD_REPLACE if listed else ldb.FLAG_MOD_DELETE
        msg["uPNSuffixes"] = ldb.MessageElement(listed, flag, "uPNSuffixes")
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

    # the record first: whatever reaches the domain's list is already written down as fabric's
    if wanted and not have_record:
        samdb.add({"dn": record, "objectClass": "container", "description": MARK})
    for name in wanted:
        if name not in owned:
            samdb.add({"dn": f"CN={name},{record}", "objectClass": "container", "description": MARK})
    if gone:                       # people leave a suffix before it leaves the list
        by_hand = pass_over_people()
        write_list()
        for name in sorted(gone):  # last: a run that stops before here finds them again and finishes
            samdb.delete(f"CN={name},{record}")
            changed.append(f"sign-in suffix {name} taken off: it is set no longer")
    else:
        write_list()
        by_hand = pass_over_people()
    if changed and by_hand:
        changed.append("long names set by hand, left as they are: " + ", ".join(sorted(by_hand)))
    return changed
