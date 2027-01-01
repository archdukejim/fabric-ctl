import getpass
import os
import sys

from fabriclib.backup.read_backup_key import read_backup_key
from fabriclib.backup.read_build import read_build
from fabriclib.carryover.carry_over import carry_over
from fabriclib.carryover.carry_record import read_carry_record
from fabriclib.carryover.check_source import check_source
from fabriclib.carryover.parts import BEFORE_SETUP, BUILT, ORDER, WORK_DIR
from fabriclib.common.ask import ask
from fabriclib.common.errors import ValidationError
from fabriclib.common.load_vars import load_vars

USAGE = """usage: fabricctl carry-over plan <bundle.fabric.tar> [--key-file PATH | --key-stdin]
       fabricctl carry-over run <bundle.fabric.tar> [--only PART …] [--no-passwords] [--yes]
                                [--key-file PATH | --key-stdin]
       fabricctl carry-over status
  Takes what an old install held into a new one of another AD domain (manual 1.3.7.16). The file is a backup
  bundle made by fabric 0.12.0 or later. Parts: settings and pki run before setup; dns, plan (the address plan)
  and people once fabric is set up, then signin (Keycloak's whole realm, once). Each leaves what is here already
  and lists it, but signin, which replaces this install's unused realm. People keep their passwords unless
  --no-passwords. `plan` changes nothing."""


def _parts(args, set_up):
    """Purpose: the parts a run does: those named with --only, else every built part that runs in this state.
    Inputs:  args — the command's arguments; set_up — whether fabric is set up here.
    Returns: [part] in the parts' order.
    Fails:   ValidationError: --only with no part, an unknown part, one not built, one that does not run in this
             state (saying where it runs).
    Feeds:   run_carry_over_command."""
    if "--only" not in args:
        return [p for p in BUILT if (p in BEFORE_SETUP) != set_up]
    named = []
    for a in args[args.index("--only") + 1:]:
        if a.startswith("--"):
            break
        named.append(a)
    if not named:
        raise ValidationError(f"--only needs a part: one or more of {', '.join(ORDER)}")
    for part in named:
        if part not in ORDER:
            raise ValidationError(f"no part {part!r}: one of {', '.join(ORDER)}")
        if part not in BUILT:
            raise ValidationError(f"the {part} part is not built in this release (manual 1.3.7.17): nothing "
                                  "was changed")
        if part in BEFORE_SETUP and set_up:
            raise ValidationError(f"the {part} part runs before setup, and fabric is set up here: nothing was "
                                  "changed")
        if part not in BEFORE_SETUP and not set_up:
            raise ValidationError(f"the {part} part runs once fabric is set up here (`sudo fabricctl setup`): "
                                  "nothing was changed")
    return [p for p in ORDER if p in named]


def _run(args, base, config_dir, path, version, set_up, actor, work_dir):
    """Purpose: `carry-over plan` and `carry-over run`: the parts named checked, the key read, and carry_over run,
             asked to confirm unless --yes.
    Inputs:  args — the arguments after the file; base — the install root; config_dir — fabric's config folder;
             path — the source; version — this package's fabric version; set_up — whether fabric is set up here;
             actor — who (audit); work_dir — the folder used before setup.
    Returns: exit status: 0 done, 1 not confirmed.
    Fails:   ValidationError from every part and check (printed by the caller); OSError.
    Feeds:   run_carry_over_command."""
    running = args[0] == "run"
    named = _parts(args, set_up) if running and "--only" in args else None
    check_source(path, version, load_vars(os.path.join(config_dir, "vars.yaml")) if set_up else None)
    key = read_backup_key(args, {}, opening=True)
    sure = "--yes" in args or "-y" in args
    out = carry_over(base, config_dir, path, key, version, actor, named=named, passwords="--no-passwords" not in args,
                     running=running, work_dir=work_dir, confirm=None if sure else lambda parts: ask(
                         "carry_over.confirm", f"Carry over {', '.join(parts)} from this file. Type 'yes' to "
                         "continue: ").lower() == "yes")
    if out["state"] == "nothing":
        print("no part runs here now")
    if out["state"] == "declined":
        print("nothing changed")
        return 1
    if out["settings_file"]:
        print(f"  Run setup with it: sudo fabricctl setup --file {out['settings_file']}")
    return 0


def run_carry_over_command(args, base, cli, work_dir=WORK_DIR):
    """Purpose: `fabricctl carry-over plan | run | status` (manual 1.3.7.16.4, 1.3.7.17): routes, asks and
             prints.
    Inputs:  args — the arguments after `carry-over`; base — the install root; cli — the cli.py this runs from
             (its package's version is this release's); work_dir — where the settings file and the record are
             kept before setup (tests give their own).
    Returns: exit status: 0 done, 1 refused or not confirmed (the reason printed), 2 usage.
    Fails:   never raises ValidationError (printed); OSError propagates.
    Feeds:   cli.main."""
    op = args[0] if args else ""
    config_dir = os.path.join(base, "fabric", "config")
    set_up = os.path.exists(os.path.join(config_dir, "vars.yaml"))
    try:
        if op == "status" and len(args) == 1:
            record = read_carry_record(config_dir, work_dir)
            for part in ORDER:
                if part in record:
                    r = record[part]
                    print(f"{part}: {r['when']}, from {r['file']} (made {r['made']}): {len(r['did'])} done, "
                          f"{len(r['listed'])} left")
                    for what, why in r["listed"]:
                        print(f"  left: {what} — {why}")
            if not record:
                print("no part of a carry-over has run here")
            return 0
        if op in ("plan", "run") and len(args) >= 2 and not args[1].startswith("-"):
            version = read_build(os.path.dirname(os.path.dirname(os.path.dirname(cli))))["version"]
            return _run(args, base, config_dir, args[1], version, set_up, getpass.getuser(), work_dir)
    except ValidationError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(USAGE)
    return 2
