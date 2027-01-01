import getpass
import os
import sys

from fabriclib.backup.bundle_key_from import bundle_key_from
from fabriclib.backup.read_backup_key import read_backup_key
from fabriclib.backup.read_build import read_build
from fabriclib.carryover.carried_settings import carried_settings
from fabriclib.carryover.carry_dns import carry_dns
from fabriclib.carryover.carry_people import carry_people
from fabriclib.carryover.carry_plan import carry_plan
from fabriclib.carryover.carry_realm import carry_realm
from fabriclib.carryover.carry_record import read_carry_record, write_carry_record
from fabriclib.carryover.check_source import check_source
from fabriclib.carryover.parts import BEFORE_SETUP, BUILT, ORDER, WORK_DIR
from fabriclib.carryover.place_ca import place_ca
from fabriclib.carryover.place_radius_secrets import place_radius_secrets
from fabriclib.carryover.plan_carry_over import plan_carry_over
from fabriclib.carryover.read_source import read_source
from fabriclib.carryover.write_settings_file import write_settings_file
from fabriclib.common.ask import ask
from fabriclib.common.errors import ValidationError
from fabriclib.common.load_vars import load_vars
from fabriclib.common.write_audit import write_audit
from fabriclib.grants.sync_grants import sync_grants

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
            raise ValidationError(f"the {part} part is not built in this release (manual 1.3.7.NEW-file): nothing "
                                  "was changed")
        if part in BEFORE_SETUP and set_up:
            raise ValidationError(f"the {part} part runs before setup, and fabric is set up here: nothing was "
                                  "changed")
        if part not in BEFORE_SETUP and not set_up:
            raise ValidationError(f"the {part} part runs once fabric is set up here (`sudo fabricctl setup`): "
                                  "nothing was changed")
    return [p for p in ORDER if p in named]


def _show(plan, only=None):
    """Purpose: print a plan.
    Inputs:  plan — plan_carry_over's; only — the parts to show, or None for all.
    Returns: None.
    Fails:   never.
    Feeds:   run_carry_over_command."""
    for row in plan:
        if only is None or row["part"] in only:
            print(f"{row['part']}:")
            for line in row["lines"]:
                print(f"  {line}")


def _run(args, base, config_dir, path, version, set_up, actor, work_dir):
    """Purpose: `carry-over plan` and `carry-over run`: the source checked, its key asked, the plan shown, and for
             a run each part done in order, recorded and audited.
    Inputs:  args — the arguments after the file; base — the install root; config_dir — fabric's config folder;
             path — the source; version — this package's fabric version; set_up — whether fabric is set up here;
             actor — who (audit); work_dir — the folder used before setup.
    Returns: exit status: 0 done, 1 not confirmed.
    Fails:   ValidationError from every part and check (printed by the caller); OSError.
    Feeds:   run_carry_over_command."""
    running = args[0] == "run"
    v = load_vars(os.path.join(config_dir, "vars.yaml")) if set_up else None
    manifest = check_source(path, version, v)
    parts = _parts(args, set_up) if running else None
    identity = bundle_key_from(path, **read_backup_key(args, {}, opening=True))
    old, _ = read_source(path, identity, manifest, secrets=False)
    print(f"{path}: {manifest.get('host')}, {manifest.get('made')}, fabric {manifest.get('fabric_version')}, "
          f"domain {manifest.get('domain')}, AD domain {manifest.get('ad_domain')}")
    passwords = "--no-passwords" not in args
    plan = plan_carry_over(base, config_dir, manifest, old, set_up, source=(path, identity), passwords=passwords,
                           people=carry_people, realm=carry_realm, plan=carry_plan,
                           carried=read_carry_record(config_dir, work_dir))
    _show(plan, parts)
    if not running:
        return 0
    if "--only" not in args:        # a part with nothing to do here is passed by, unless it was asked for by name
        parts = [p for p in parts if not next(row["skip"] for row in plan if row["part"] == p)]
    refused = [row for row in plan if row["part"] in parts and not row["runs"]]
    if refused:
        raise ValidationError(f"the {refused[0]['part']} part does not run: {refused[0]['lines'][-1]}. Nothing "
                              "was changed")
    if not parts:
        print("no part runs here now")
        return 0
    if "--yes" not in args and "-y" not in args and \
            ask("carry_over.confirm", f"Carry over {', '.join(parts)} from this file. Type 'yes' to continue: "
                ).lower() != "yes":
        print("nothing changed")
        return 1
    old, old_secrets = read_source(path, identity, manifest)
    before = [p for p in parts if p in BEFORE_SETUP]
    for part in parts:
        did, listed = [], []
        if part == "settings" or (part == "pki" and "settings" not in parts):
            out = write_settings_file(old, before, work_dir)
            did.append({"written": f"{out['settings']} settings written to {out['path']}",
                        "same": f"{out['path']} holds them already",
                        "kept": f"{out['path']} is there already and differs: left as it is (remove it to have "
                                "it written again)"}[out["state"]])
            print(f"  {did[-1]}\n  Run setup with it: sudo fabricctl setup --file {out['path']}")
            kept = place_radius_secrets(config_dir, carried_settings(old, before)[0], old_secrets) \
                if part == "settings" else []
            if kept:                         # an access point holds its copy: a new one would lock it out
                did.append(f"the shared secret of {len(kept)} RADIUS client(s) kept ({', '.join(kept)})")
                print(f"  {did[-1]}")
        if part == "pki":
            out = place_ca(base, config_dir, path, identity, manifest, old_secrets)
            did.append(f"the CA {'is in place already' if out['state'] == 'same' else 'put in place'} "
                       f"(root {out['fingerprint']})")
            print(f"  {did[-1]}")
        if part == "dns":
            out = carry_dns(config_dir, old, old_secrets)
            did, listed = out["added"], out["listed"]
            print(f"  dns: {len(did)} added, {len(listed)} left")
        if part == "plan":
            out = carry_plan(v, path, identity, actor)
            did, listed = out["added"], out["listed"]
            print(f"  plan: {len(did)} added, {len(listed)} left")
        if part == "people":
            out = carry_people(v, path, identity, passwords=passwords)
            if out["added"]:                 # their site's group reaches the grants at once (1.6.13.4)
                sync_grants(v, actor, "cli", quiet=True)
            did, listed = out["added"], out["listed"]
            print(f"  people: {len(did)} added, {len(listed)} listed")
        if part == "signin":
            out = carry_realm(config_dir, v, path, identity)
            did, listed = out["added"], out["listed"]
            print(f"  signin: the realm carried whole ({len(did) - 1} clients, providers and flows named above)")
        for what, why in listed:
            print(f"  left: {what} — {why}")
        write_carry_record(config_dir, part, manifest, path, did, listed, set_up, work_dir)
        write_audit(actor, f"CARRY_OVER_{part.upper()}", f"file={os.path.basename(path)} made={manifest.get('made')} "
                    f"did={len(did)} left={len(listed)}")
    return 0


def run_carry_over_command(args, base, cli, work_dir=WORK_DIR):
    """Purpose: `fabricctl carry-over plan | run | status` (manual 1.3.7.16.4, 1.3.7.NEW-file): routes, asks and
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
