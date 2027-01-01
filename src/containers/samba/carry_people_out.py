import base64

from directory_scope import find_groups, find_people
from group_kind import group_kind
from group_store import read_managers
from person_record import person_record

UF_ACCOUNTDISABLE = 0x2
ATTRS = ("sAMAccountName", "uidNumber", "gidNumber", "unixHomeDirectory", "loginShell", "userPrincipalName",
         "userAccountControl", "pwdLastSet", "unicodePwd", "memberOf")


def carry_people_out(samdb, bundles=()):
    """Purpose: the domain's people and an admin's own groups as the carry-over takes them into another domain
             (manual 1.3.7.16.2, 1.3.7.16.3): each person's fields, POSIX identity, long name, state, the groups
             they are in with what kind each is, and their password's hash as the DC stores it; each of the
             admins' own groups with its gid, members and managers. Read by root on the DC's own database: the
             hash is returned only here, and the caller keeps it inside the encrypted bundle.
    Inputs:  samdb — SamDB (the system's); bundles — the names of the groups the settings make (ldap_groups), which are
             fabric's, not an admin's own.
    Returns: {"people": [{uid, fields {person_record's}, uidNumber, gidNumber, home, shell, upn, disabled,
             must_change, hash (base64, "" for none), groups [{name, kind}]}], "groups": [{name, description, gid,
             members [names], managers {group_store's record}}]}, both sorted by name.
    Fails:   ldb.LdbError from a search; ValueError for a managers' record that is not JSON.
    Feeds:   carry_tool (op "export")."""
    names, groups = {}, []
    found = find_groups(samdb, attrs=["sAMAccountName", "description", "gidNumber", "member"])
    people = find_people(samdb, attrs=ATTRS)
    kinds = {str(g["sAMAccountName"][0]): group_kind(samdb, str(g["sAMAccountName"][0]), bundles)["kind"]
             for g in found}
    for m in (*found, *people):
        names[str(m.dn).lower()] = str(m["sAMAccountName"][0])
    for g in found:
        name = str(g["sAMAccountName"][0])
        if kinds[name] != "own":
            continue
        groups.append({"name": name, "description": str(g.get("description", [""])[0]),
                       "gid": int(str(g["gidNumber"][0])) if "gidNumber" in g else None,
                       "members": sorted(names[str(d).lower()] for d in g.get("member", [])
                                         if str(d).lower() in names),
                       "managers": read_managers(samdb, str(g.dn))})
    out = []
    for m in people:
        uac = int(str(m.get("userAccountControl", ["0"])[0]))
        held = m.get("unicodePwd")
        out.append({"uid": str(m["sAMAccountName"][0]), "fields": person_record(samdb, str(m.dn)),
                    "uidNumber": int(str(m["uidNumber"][0])) if "uidNumber" in m else None,
                    "gidNumber": int(str(m["gidNumber"][0])) if "gidNumber" in m else None,
                    "home": str(m.get("unixHomeDirectory", [""])[0]), "shell": str(m.get("loginShell", [""])[0]),
                    "upn": str(m.get("userPrincipalName", [""])[0]), "disabled": bool(uac & UF_ACCOUNTDISABLE),
                    "must_change": str(m.get("pwdLastSet", ["0"])[0]) == "0",
                    "hash": base64.b64encode(bytes(held[0])).decode() if held else "",
                    "groups": sorted(({"name": names[str(d).lower()], "kind": kinds[names[str(d).lower()]]}
                                      for d in m.get("memberOf", []) if names.get(str(d).lower()) in kinds),
                                     key=lambda g: g["name"])})
    return {"people": sorted(out, key=lambda p: p["uid"]), "groups": sorted(groups, key=lambda g: g["name"])}
