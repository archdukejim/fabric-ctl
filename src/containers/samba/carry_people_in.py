import base64
import secrets

import ldb
from samba.dsdb import GTYPE_SECURITY_GLOBAL_GROUP

import paths
from group_kind import FABRIC_PREFIXES, group_kind
from group_names import site_group
from group_store import EMPTY, write_managers
from person_record import FIELDS

# DSDB_CONTROL_BYPASS_PASSWORD_HASH_OID: unicodePwd stored as given, not hashed again (spike Q19, 2.3.6.31)
BYPASS = "local_oid:1.3.6.1.4.1.7165.4.3.12:0"
THERE = "one of that name is there already, and is left as it is"
NO_PASSWORD = "carried without a password: reset it (People, Reset password) and give them the new one"
JOINED = ("own", "bundle", "fabric")        # the kinds of group a carried person is put back into
SET_AFTER = tuple(f for f in FIELDS if f not in ("first", "last", "email", "manager"))


def _account(samdb, name):
    """Purpose: the account or group of a name, whatever it is.
    Inputs:  samdb — SamDB; name — a sAMAccountName.
    Returns: the ldb.Message (dn, objectClass, uidNumber, gidNumber, member), or None.
    Fails:   ldb.LdbError from the search.
    Feeds:   carry_people_in."""
    found = samdb.search(base=str(samdb.domain_dn()), scope=ldb.SCOPE_SUBTREE,
                         expression=f"(sAMAccountName={ldb.binary_encode(name)})",
                         attrs=["objectClass", "uidNumber", "gidNumber", "member"])
    return found[0] if found else None


def _number_taken(samdb, number):
    """Purpose: whether a uid or gid number is anyone's in the domain.
    Inputs:  samdb — SamDB; number — int.
    Returns: bool.
    Fails:   ldb.LdbError from the search.
    Feeds:   carry_people_in."""
    return bool(samdb.search(base=str(samdb.domain_dn()), scope=ldb.SCOPE_SUBTREE,
                             expression=f"(|(uidNumber={int(number)})(gidNumber={int(number)}))", attrs=["dn"]))


def _replace(samdb, dn, attr, value, controls=None):
    """Purpose: one attribute replaced.
    Inputs:  samdb — SamDB; dn — the entry; attr — its name; value — str or bytes; controls — LDAP controls.
    Returns: None.
    Fails:   ldb.LdbError.
    Feeds:   _make_person."""
    msg = ldb.Message(ldb.Dn(samdb, dn))
    msg[attr] = ldb.MessageElement(value, ldb.FLAG_MOD_REPLACE, attr)
    samdb.modify(msg, controls or [])


def _mark_rekey(samdb, dn):
    """Purpose: mark a person carried with their hash as having no Kerberos keys yet (fabricRekeyPending, on the
             auxiliary class fabricCarried): fabric's sign-in step in Keycloak reads the mark, sets the password
             again from what the person typed at their first sign-in, and removes it (manual 1.3.7.16.3).
    Inputs:  samdb — SamDB (the system's); dn — the account.
    Returns: None.
    Fails:   ldb.LdbError from AD.
    Feeds:   _make_person."""
    # two changes: AD refuses the attribute in the change that adds its class (as save_role does it)
    msg = ldb.Message(ldb.Dn(samdb, dn))
    msg["objectClass"] = ldb.MessageElement(["fabricCarried"], ldb.FLAG_MOD_ADD, "objectClass")
    samdb.modify(msg)
    _replace(samdb, dn, "fabricRekeyPending", "TRUE")


def _make_person(samdb, p, site, gid, passwords):
    """Purpose: one carried person made in OU=people with the ids they had, their fields and state, in this
             install's site group; their password's hash stored as it was, so the password they know still signs
             them in where it is checked against the hash (manual 1.3.7.16.3). The account is first made with a
             random password nobody learns, which the hash then replaces; the account is then marked as having
             no Kerberos keys yet (_mark_rekey).
    Inputs:  samdb — SamDB (the system's); p — the person (carry_people_out's); site — this install's site; gid —
             this install's primary gid for people; passwords — False to carry no hash.
    Returns: "" when the hash was carried, else why no password was (the caller lists it).
    Fails:   ldb.LdbError from AD.
    Feeds:   carry_people_in."""
    uid, fields = p["uid"], p.get("fields") or {}
    where = paths.folder_dn(samdb, "people")
    samdb.newuser(uid, "Aa1!" + secrets.token_urlsafe(40), force_password_change_at_next_login_req=False,
                  useusernameascn=True, userou=paths.relative(samdb, where), givenname=fields.get("first") or None,
                  surname=fields.get("last") or None, mailaddress=fields.get("email") or None,
                  uidnumber=p["uidNumber"], gidnumber=gid, loginshell=p.get("shell") or "/bin/bash",
                  unixhome=p.get("home") or f"/home/{uid}", uid=uid)
    dn = f"CN={uid},{where}"
    for field in SET_AFTER:
        if fields.get(field):
            _replace(samdb, dn, FIELDS[field], str(fields[field]))
    why = ""
    if passwords and p.get("hash"):
        _replace(samdb, dn, "unicodePwd", base64.b64decode(p["hash"]), [BYPASS])
        _replace(samdb, dn, "pwdLastSet", "0" if p.get("must_change") else "-1")
        if not p.get("must_change"):        # a password that must be changed makes its keys at the change
            _mark_rekey(samdb, dn)
    else:
        _replace(samdb, dn, "pwdLastSet", "0")
        why = NO_PASSWORD
    if p.get("disabled"):
        samdb.disable_account(f"(sAMAccountName={ldb.binary_encode(uid)})")
    samdb.add_remove_group_members(site_group(site), [uid], add_members_operation=True)
    return why


def carry_people_in(samdb, data, site, gid, bundles=(), passwords=True, dry=False):
    """Purpose: the carry-over's `people` part inside the new DC (manual 1.3.7.16.2, 1.3.7.16.3): the admins' own
             groups and the people made again under the same names and ids, each person put back into the groups
             of theirs this domain has, each group's managers set. Nothing here is changed: a name or an id that
             is taken is listed and left, so a second run adds nothing.
    Inputs:  samdb — SamDB (the system's: root on the DC's own database); data — carry_people_out's result; site —
             this install's site name; gid — this install's primary gid for people; bundles — the names of the
             groups the settings make (ldap_groups); passwords — False to carry no hash; dry — True to change nothing.
    Returns: {"added": [str], "listed": [[what, why]]}. Listed: a person or group whose name or id is taken; a
             person carried without a password; a membership of a tier's group (given again by hand, not
             carried); a person without a uid number.
    Fails:   ldb.LdbError from AD; ValueError for data that is not carry_people_out's.
    Feeds:   carry_tool (op "import")."""
    if not isinstance(data, dict) or not isinstance(data.get("people"), list):
        raise ValueError("the file's people are not a carry-over's (no list of people)")
    added, listed, mine, made_groups = [], [], [], []
    for g in data.get("groups") or []:
        have = _account(samdb, g["name"])
        what = f"group {g['name']}"
        if have is not None:
            if "group" not in [str(c) for c in have["objectClass"]] or \
                    str(have.get("gidNumber", [""])[0]) != str(g.get("gid") or ""):
                listed.append([what, THERE])
            continue
        if g.get("gid") is None or _number_taken(samdb, g["gid"]):
            listed.append([what, f"its gid {g.get('gid')} is taken here" if g.get("gid") is not None
                           else "it has no gid"])
            continue
        if not dry:
            samdb.newgroup(g["name"], groupou=paths.relative(samdb, paths.folder_dn(samdb, "groups")),
                           grouptype=GTYPE_SECURITY_GLOBAL_GROUP, description=g.get("description") or None,
                           gidnumber=str(g["gid"]))
        made_groups.append(g)
        added.append(what)
    for p in data["people"]:
        uid, what = p["uid"], f"person {p['uid']}"
        have = _account(samdb, uid)
        if have is not None:
            if str(have.get("uidNumber", [""])[0]) == str(p.get("uidNumber") or ""):
                mine.append(p)                       # the same person: carried before, or made by setup
            else:
                listed.append([what, THERE])
            continue
        if p.get("uidNumber") is None:
            listed.append([what, "they have no uid number: make them again by hand"])
            continue
        mail = (p.get("fields") or {}).get("email")
        if _number_taken(samdb, p["uidNumber"]):
            listed.append([what, f"their uid number {p['uidNumber']} is taken here"])
            continue
        if mail and samdb.search(base=str(samdb.domain_dn()), scope=ldb.SCOPE_SUBTREE,
                                 expression=f"(mail={ldb.binary_encode(mail)})", attrs=["dn"]):
            listed.append([what, f"their e-mail address {mail} is someone's here"])
            continue
        if dry:
            why = "" if passwords and p.get("hash") else NO_PASSWORD
        else:
            why = _make_person(samdb, p, site, gid, passwords)
        mine.append(p)
        added.append(what)
        if why:
            listed.append([what, why])
    wanted = [(p["uid"], g["name"], g.get("kind")) for p in mine for g in p.get("groups") or []]
    wanted += [(member, g["name"], "own") for g in made_groups for member in g.get("members") or []]
    for member, group, kind in sorted(set(wanted)):
        what = f"{member} in {group}"
        if kind == "tier":
            listed.append([what, "a tier's group is never carried: give it again by hand"])
            continue
        if kind not in JOINED or group.lower().startswith(FABRIC_PREFIXES):
            continue                                 # computed from grants, filled by fabric, a site's own, AD's
        have, who = _account(samdb, group), _account(samdb, member)
        if dry and (have is None or who is None):
            if any(g["name"] == group for g in made_groups):
                added.append(what)
            continue
        if have is None or who is None or group_kind(samdb, group, bundles)["kind"] not in JOINED:
            continue
        if str(who.dn).lower() in {str(d).lower() for d in have.get("member", [])}:
            continue
        if not dry:
            samdb.add_remove_group_members(group, [member], add_members_operation=True)
        added.append(what)
    for g in made_groups:
        record = {**EMPTY, **(g.get("managers") or {})}
        record["managers"] = [m for m in record["managers"] if dry or _account(samdb, m) is not None]
        if record["only_from"] and not dry and _account(samdb, record["only_from"]) is None:
            record["only_from"] = ""                 # the group it named was not carried
        if record["managers"] and not dry:
            write_managers(samdb, str(_account(samdb, g["name"]).dn), record,
                           str(_account(samdb, record["managers"][0]).dn))
    return {"added": added, "listed": listed}
