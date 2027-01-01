import json
import os
import shutil
import tempfile

from fabriclib.backup.backup_plan import DUMPS
from fabriclib.backup.open_section import open_section
from fabriclib.carryover.carry_request import carry_request
from fabriclib.carryover.dump_people import FOLDER, NAME, settings_groups
from fabriclib.common.errors import ValidationError

PACKED = os.path.join(DUMPS, "directory", FOLDER, NAME).lstrip("/")     # as the directory section packs it


def carry_people(v, path, identity, passwords=True, dry=False, request=carry_request, scratch_root="/run"):
    """Purpose: the carry-over's `people` part on a set-up install (manual 1.3.7.16.2, 1.3.7.16.3,
             1.3.7.NEW-file): the bundle's people file unpacked into RAM, handed to the new DC on stdin and
             removed. People and the admins' own groups are made again under the same names and ids, each person
             with their password's hash, in the groups of theirs this domain has.
    Inputs:  v — this install's vars (site_name, ldap_groups: the users gid and the groups the settings make); path —
             the bundle; identity — its private key; passwords — False to carry no hash (each person's password
             is then reset by an admin); dry — True to change nothing; request — the call to the DC (tests);
             scratch_root — where the scratch folder is made (tests).
    Returns: {"added": [str], "listed": [(what, why)]}.
    Fails:   ValidationError: the bundle holds no people file (made while the DC was not running), a wrong key or
             a section cut short (open_section), the DC not running or refusing; OSError.
    Feeds:   carryover/run_carry_over_command, carryover/plan_carry_over."""
    scratch = tempfile.mkdtemp(prefix="fabric-carry-over-", dir=scratch_root)
    try:
        try:
            open_section(path, "directory", identity, dest=scratch, only=[PACKED])
        except ValidationError as exc:
            raise ValidationError("the bundle holds no people to carry (its domain controller was not running when "
                                  f"it was made): {exc}") from None
        with open(os.path.join(scratch, PACKED)) as f:
            data = json.load(f)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    gid = next((int(g["gidNumber"]) for g in v.get("ldap_groups") or [] if g.get("name") == "users"), 5000)
    out = request({"op": "import", "data": data, "site": v["site_name"], "gid": gid, "passwords": bool(passwords),
                   "bundles": settings_groups(v), "dry": bool(dry)})
    return {"added": out["added"], "listed": [tuple(pair) for pair in out["listed"]]}
