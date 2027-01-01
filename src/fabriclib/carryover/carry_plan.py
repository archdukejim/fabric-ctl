import json
import os
import shutil
import subprocess
import tempfile

from fabriclib.backup.backup_plan import DUMPS
from fabriclib.backup.open_section import open_section
from fabriclib.carryover.dump_people import FOLDER
from fabriclib.carryover.dump_plan import NAME
from fabriclib.carryover.plan_changes import plan_changes
from fabriclib.common.errors import ValidationError
from fabriclib.federation.read_address_plan import read_address_plan
from fabriclib.ipam.common.edit_plan import edit_plan
from fabriclib.ipam.common.site_plan import site_plan
from fabriclib.ipam.read_plan import read_plan

PACKED = os.path.join(DUMPS, "directory", FOLDER, NAME).lstrip("/")     # as the directory section packs it


def _apply():
    """Purpose: `fabricctl --apply`, its output on the terminal.
    Inputs:  none.
    Returns: None.
    Fails:   ValidationError when the apply fails.
    Feeds:   carry_plan (the default apply)."""
    if subprocess.run(["fabricctl", "--apply"]).returncode != 0:
        raise ValidationError("the address plan was carried, but `fabricctl --apply` failed (its own lines above "
                              "say why): DHCP, DNS and the firewall follow the plan once an apply passes")


def _read_file(path, identity, scratch_root):
    """Purpose: the bundle's plan file, unpacked into RAM, read and removed.
    Inputs:  path — the bundle; identity — its private key; scratch_root — where the scratch folder is made.
    Returns: the old site's plan (site_plan's).
    Fails:   ValidationError: the bundle holds no plan file, a wrong key or a section cut short, or a file that
             is not a plan; OSError.
    Feeds:   carry_plan."""
    scratch = tempfile.mkdtemp(prefix="fabric-carry-over-", dir=scratch_root)
    try:
        try:
            open_section(path, "directory", identity, dest=scratch, only=[PACKED])
        except ValidationError as exc:
            raise ValidationError("the bundle holds no address plan to carry (its domain controller was not "
                                  f"running when it was made): {exc}") from None
        with open(os.path.join(scratch, PACKED)) as f:
            data = json.load(f)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    if not isinstance(data, dict) or not isinstance(data.get("plan"), dict):
        raise ValidationError("the bundle's address plan is not a carry-over's (no plan in it)")
    return data["plan"]


def carry_plan(v, path, identity, actor="root", dry=False, apply=None, edit=edit_plan, read=read_plan,
               networks=read_address_plan, scratch_root="/run"):
    """Purpose: the carry-over's `plan` part on a set-up install (manual 1.3.7.16.2, 1.3.7.NEW-file): the old
             site's address plan, read from the bundle, added to this site's where it is not there yet
             (plan_changes), written in one change as every change of the plan is (edit_plan: checked, as the
             DC's agent account, audited), then an apply, so Kea, DNS and the firewall are rendered from it.
    Inputs:  v — this install's vars (site_name, dc_name, fabric_subnet, dns); path — the bundle; identity — its
             private key; actor — who (audit); dry — True to change nothing; apply — callable running the apply
             (tests), default `fabricctl --apply`; edit, read, networks — the plan's write and reads (tests);
             scratch_root — where the scratch folder is made (tests).
    Returns: {"added": [str], "listed": [(what, why)]}.
    Fails:   ValidationError: the bundle holds no plan file, a wrong key (open_section), the DC not answering or
             refusing the change (the entries written before the refused one stay, and a second run adds the
             rest), or the apply failing after the plan was written; OSError.
    Feeds:   carryover/run_carry_over_command, carryover/plan_carry_over."""
    old = _read_file(path, identity, scratch_root)
    if dry:
        here = read(v, of=v["site_name"])
        _, added, listed = plan_changes(v, old, site_plan(here, v["site_name"]), here, networks(v))
        return {"added": added, "listed": listed}
    out = {}

    def change(plan, here, org):
        changes, out["added"], out["listed"] = plan_changes(v, old, plan, here, org)
        return changes, None, f"carried={len(out['added'])} left={len(out['listed'])}", []
    edit(v, actor, "", "IPAM_PLAN_CARRIED", change, source="cli", networks=True)
    if out["added"]:
        (apply or _apply)()
    return out
