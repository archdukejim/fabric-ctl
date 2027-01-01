from check_grant import check_grant
from grant_members import find_group
from grant_names import FIELDS
from grant_store import read_grant, write_grant

THERE = "a grant of that name is here and differs: it is left as it is"


def carry_grants_in(samdb, grants, coming=(), dry=False):
    """Purpose: the grants of the carry-over's `people` part inside the new DC (manual 1.3.7.16.2, 1.6.13.4): each
             of the old domain's grants stored again under its name, checked as a grant made by hand is. Nothing
             here is changed: a grant of that name is left (the grants every install ships are here already), and
             one that names a group or a site this domain does not have is listed with the reason. The caller
             compiles them (sync_grants), so no group or policy is written here.
    Inputs:  samdb — SamDB (the system's); grants — grant_store.read_grants' list from the old domain; coming —
             the names of the groups this run adds (a plan has not made them yet); dry — True to change nothing.
    Returns: {"added": [str], "listed": [[what, why]]}.
    Fails:   ldb.LdbError from AD (the store missing: the domain has not converged); ValueError for grants that
             are not a list of named records.
    Feeds:   carry_tool (op "import")."""
    if not isinstance(grants, list) or not all(isinstance(g, dict) and g.get("name") for g in grants):
        raise ValueError("the file's grants are not a carry-over's (no list of named grants)")
    added, listed, coming = [], [], {str(c).lower() for c in coming}
    for g in grants:
        what, fields = f"grant {g['name']}", {**FIELDS, **{k: g[k] for k in FIELDS if k in g}}
        have = read_grant(samdb, g["name"])
        if have is not None:
            if {k: have[k] for k in FIELDS} != fields:
                listed.append([what, THERE])
            continue
        named = [n for n in (*fields["who"], *fields["where"]) if isinstance(n, str)]
        waits = [n for n in named if find_group(samdb, n) is None and n.lower() in coming]
        if dry and waits:
            added.append(what)               # its groups are made by the run: checked then
            continue
        try:
            checked = check_grant(samdb, {**fields, "name": g["name"]})
        except ValueError as e:
            listed.append([what, str(e)])
            continue
        if not dry:
            write_grant(samdb, checked)
        added.append(what)
    return {"added": added, "listed": listed}
