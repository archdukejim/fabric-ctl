import json
import os
import shutil
import tempfile

from fabriclib.backup.backup_plan import DUMPS
from fabriclib.backup.open_section import open_section
from fabriclib.carryover.dump_machines import NAME
from fabriclib.carryover.dump_people import FOLDER
from fabriclib.common.errors import ValidationError
from fabriclib.directory.list_machines import list_machines

PACKED = os.path.join(DUMPS, "directory", FOLDER, NAME).lstrip("/")     # as the directory section packs it
WHY = ("it is still joined to the old domain: it leaves that one and joins this one (manual 4.6.6, 4.6.7). Nothing "
       "was made for it here")


def carry_machines(v, path, identity, dry=False, read=list_machines, scratch_root="/run"):
    """Purpose: the carry-over's `machines` part on a set-up install (manual 1.3.7.16.2, 1.3.7.17, decision
             2.1.3.14): a list only. Each machine the old domain had joined that this domain does not have is
             listed as left, so the record and the console's Backups page say host by host what still has to
             join. Nothing is made: no machine account ahead of a join. A machine that has joined since is no
             longer listed, so a later run shows what remains.
    Inputs:  v — this install's vars (site_name, dc_name); path — the bundle; identity — its private key; dry —
             unused (the part changes nothing either way; the plan calls it so); read — this domain's machines
             (tests); scratch_root — where the scratch folder is made (tests).
    Returns: {"added": [], "listed": [(what, why)]}, by name.
    Fails:   ValidationError: the bundle holds no machines file (made while the DC was not running, or by a
             release before this part), a wrong key or a section cut short (open_section), a file that is not a
             list of machines, or this DC not answering; OSError.
    Feeds:   carryover/carry_over, carryover/plan_carry_over."""
    scratch = tempfile.mkdtemp(prefix="fabric-carry-over-", dir=scratch_root)
    try:
        try:
            open_section(path, "directory", identity, dest=scratch, only=[PACKED])
        except ValidationError as exc:
            raise ValidationError("the bundle holds no list of machines (its domain controller was not running "
                                  f"when it was made): {exc}") from None
        with open(os.path.join(scratch, PACKED)) as f:
            data = json.load(f)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    if not isinstance(data, dict) or not isinstance(data.get("machines"), list):
        raise ValidationError("the bundle's list of machines is not a carry-over's (no machines in it)")
    here = {str(m.get("name") or "").lower() for m in read(v)}
    listed = []
    for m in data["machines"]:
        name = str((m or {}).get("name") or "").lower()
        if name and name not in here:
            about = ", ".join(x for x in (str(m.get("os") or ""), str(m.get("type") or "")) if x)
            listed.append((f"machine {name}" + (f" ({about})" if about else ""), WHY))
    return {"added": [], "listed": sorted(listed)}
