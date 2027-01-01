import ldb

from add_sudo_rule import add_sudo_rule
from create_host_group import create_host_group
from host_groups import PREFIX
from list_sudo_rules import list_sudo_rules

THERE = "a rule of that name is here and differs: it is left as it is"
OUTSIDE = "it was made outside fabric's editor: it is not carried (make it again the same way)"


def _known(samdb, name):
    """Purpose: whether a person or a group of that name is in the domain.
    Inputs:  samdb — SamDB; name — a sAMAccountName.
    Returns: bool.
    Fails:   ldb.LdbError from the search.
    Feeds:   carry_sudo_in."""
    return bool(samdb.search(base=str(samdb.domain_dn()), scope=ldb.SCOPE_SUBTREE, attrs=["dn"],
                             expression=f"(sAMAccountName={ldb.binary_encode(name)})"))


def carry_sudo_in(samdb, lp, site, host_groups, rules, coming=(), dry=False):
    """Purpose: the host groups and sudo rules of the carry-over's `people` part inside the new DC (manual
             1.3.7.16.2, 1.6.11.7): each host group of fabric's editor made again, empty (its machines are put
             back in as each joins this domain), and each sudo rule of the editor made again with the same
             people, commands and host group, checked as a rule made by hand is. Nothing here is changed: what
             is here under the same name is left. A grant's rule is not carried (the grants are, and compile
             theirs); a group or rule made outside fabric's editor is listed.
    Inputs:  samdb — SamDB (the system's); lp — LoadParm; site — this install's site; host_groups —
             list_host_groups' list from the old domain; rules — list_sudo_rules'; coming — the names of the
             people and groups this run adds (a plan has not made them yet); dry — True to change nothing.
    Returns: {"added": [str], "listed": [[what, why]]}.
    Fails:   ldb.LdbError from AD; ValueError for lists that are not named records.
    Feeds:   carry_tool (op "import")."""
    if not all(isinstance(x, dict) and x.get("name") for x in (*host_groups, *rules)):
        raise ValueError("the file's host groups and sudo rules are not a carry-over's (no lists of named records)")
    added, listed, coming = [], [], {str(c).lower() for c in coming}
    for g in host_groups:
        what = f"host group {g['name']}"
        if _known(samdb, g["name"]):
            continue
        if not g.get("fabric") or not g["name"].lower().startswith(PREFIX):
            listed.append([what, OUTSIDE])
            continue
        if not dry:
            create_host_group(samdb, lp, site, g["name"][len(PREFIX):])
        coming.add(g["name"].lower())
        added.append(what)
        if g.get("machines"):
            listed.append([what, f"its {len(g['machines'])} machine(s) are put back in as each joins this domain"])
    here = {r["name"].lower(): r for r in list_sudo_rules(samdb, lp, site)}
    for r in rules:
        what = f"sudo rule {r['name']}"
        if r.get("kind") == "grant":
            continue                         # compiled from its grant, which is carried
        have = here.get(r["name"].lower())
        if have is not None:
            if (sorted(have["users"]), sorted(have["commands"]), have["host_group"]) != \
                    (sorted(r.get("users") or []), sorted(r.get("commands") or []), r.get("host_group") or ""):
                listed.append([what, THERE])
            continue
        if r.get("kind") != "fabric":
            listed.append([what, OUTSIDE])
            continue
        hosts = r.get("host_group") or "ALL"
        waits = [u for u in r.get("users") or [] if u != "ALL" and u.lstrip("%").lower() in coming
                 and not _known(samdb, u.lstrip("%"))]
        if dry and (waits or hosts.lower() in coming):
            added.append(what)               # who or where it names is made by the run: checked then
            continue
        if dry:
            missing = [u for u in r.get("users") or [] if u != "ALL" and not _known(samdb, u.lstrip("%"))]
            if missing or (hosts != "ALL" and not _known(samdb, hosts)):
                listed.append([what, f"no person or group {', '.join(missing)} in the domain" if missing
                               else f"no host group {hosts} in the domain"])
            else:
                added.append(what)
            continue
        try:
            add_sudo_rule(samdb, lp, site, r["name"], list(r.get("users") or []), list(r.get("commands") or []),
                          list(r.get("run_as") or []), hosts)
        except ValueError as e:
            listed.append([what, str(e)])
            continue
        added.append(what)
    return {"added": added, "listed": listed}
