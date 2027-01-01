import os

from fabriclib.backup.bundle_key_from import bundle_key_from
from fabriclib.carryover.carried_settings import carried_settings
from fabriclib.carryover.carry_dns import carry_dns
from fabriclib.carryover.carry_machines import carry_machines
from fabriclib.carryover.carry_people import carry_people
from fabriclib.carryover.carry_plan import carry_plan
from fabriclib.carryover.carry_realm import carry_realm
from fabriclib.carryover.carry_record import read_carry_record, write_carry_record
from fabriclib.carryover.carry_themes import carry_themes
from fabriclib.carryover.check_source import check_source
from fabriclib.carryover.parts import BEFORE_SETUP, BUILT, WORK_DIR
from fabriclib.carryover.place_ca import place_ca
from fabriclib.carryover.place_radius_secrets import place_radius_secrets
from fabriclib.carryover.plan_carry_over import FIRST_SIGN_IN, plan_carry_over
from fabriclib.carryover.read_source import read_source
from fabriclib.carryover.write_settings_file import write_settings_file
from fabriclib.common.errors import ValidationError
from fabriclib.common.load_vars import load_vars
from fabriclib.common.write_audit import write_audit
from fabriclib.grants.sync_grants import sync_grants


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


def carry_over(base, config_dir, path, key, version, actor, named=None, passwords=True, running=True, confirm=None,
               work_dir=WORK_DIR):
    """Purpose: the carry-over from one file, as `fabricctl carry-over plan | run` and setup's own question do it
             (manual 1.3.7.16.4, 1.3.7.17): the source checked and opened, the plan shown, and for a run each part
             done in the parts' order, recorded and audited.
    Inputs:  base — the install root; config_dir — fabric's config folder (set up here when it holds vars.yaml);
             path — the source; key — {"passphrase", "private_key"}, one of them set; version — this package's
             fabric version; actor — who (audit); named — the parts asked for by name, already checked to run in
             this state, or None for every built part that runs in this state (one with nothing to do here is then
             passed by; named, it is refused); passwords — False carries no password hash; running — False only
             shows the plan; confirm — called with the parts before anything changes, False stops (None: not
             asked); work_dir — the folder used before setup.
    Returns: {"state": "planned" | "nothing" | "declined" | "done", "parts": [part], "settings_file": the path
             the settings part wrote, or None, "left": {part: number listed and left}, "domain": the source's
             domain}.
    Fails:   ValidationError from every check and part (nothing of a part that refuses is changed; the parts done
             before it stay done and recorded); OSError.
    Feeds:   carryover/run_carry_over_command, setup/ask_carry_over, setup/detach/run_carry_over."""
    set_up = os.path.exists(os.path.join(config_dir, "vars.yaml"))
    v = load_vars(os.path.join(config_dir, "vars.yaml")) if set_up else None
    manifest = check_source(path, version, v)
    identity = bundle_key_from(path, **key)
    old, _ = read_source(path, identity, manifest, secrets=False)
    print(f"{path}: {manifest.get('host')}, {manifest.get('made')}, fabric {manifest.get('fabric_version')}, "
          f"domain {manifest.get('domain')}, AD domain {manifest.get('ad_domain')}")
    plan = plan_carry_over(base, config_dir, manifest, old, set_up, source=(path, identity), passwords=passwords,
                           people=carry_people, realm=carry_realm, plan=carry_plan, machines=carry_machines,
                           themes=carry_themes, carried=read_carry_record(config_dir, work_dir))
    parts = list(named) if named is not None else [p for p in BUILT if (p in BEFORE_SETUP) != set_up]
    _show(plan, parts if running else None)
    out = {"state": "planned", "parts": [], "settings_file": None, "left": {}, "domain": manifest.get("domain")}
    if not running:
        return out
    if named is None:               # a part with nothing to do here is passed by, unless it was asked for by name
        parts = [p for p in parts if not next(row["skip"] for row in plan if row["part"] == p)]
    refused = [row for row in plan if row["part"] in parts and not row["runs"]]
    if refused:
        raise ValidationError(f"the {refused[0]['part']} part does not run: {refused[0]['lines'][-1]}. Nothing "
                              "was changed")
    if not parts:
        return dict(out, state="nothing")
    if confirm is not None and not confirm(parts):
        return dict(out, state="declined")
    old, old_secrets = read_source(path, identity, manifest)
    before = [p for p in parts if p in BEFORE_SETUP]
    for part in parts:
        did, listed = [], []
        if part == "settings" or (part == "pki" and "settings" not in parts):
            wrote = write_settings_file(old, before, work_dir)
            did.append({"written": f"{wrote['settings']} settings written to {wrote['path']}",
                        "same": f"{wrote['path']} holds them already",
                        "kept": f"{wrote['path']} is there already and differs: left as it is (remove it to have "
                                "it written again)"}[wrote["state"]])
            print(f"  {did[-1]}")
            out["settings_file"] = wrote["path"]
            kept = place_radius_secrets(config_dir, carried_settings(old, before)[0], old_secrets) \
                if part == "settings" else []
            if kept:                         # an access point holds its copy: a new one would lock it out
                did.append(f"the shared secret of {len(kept)} RADIUS client(s) kept ({', '.join(kept)})")
                print(f"  {did[-1]}")
        if part == "pki":
            got = place_ca(base, config_dir, path, identity, manifest, old_secrets)
            did.append(f"the CA {'is in place already' if got['state'] == 'same' else 'put in place'} "
                       f"(root {got['fingerprint']})")
            print(f"  {did[-1]}")
        if part == "dns":
            got = carry_dns(config_dir, old, old_secrets)
            did, listed = got["added"], got["listed"]
            print(f"  dns: {len(did)} added, {len(listed)} left")
        if part == "plan":
            got = carry_plan(v, path, identity, actor)
            did, listed = got["added"], got["listed"]
            print(f"  plan: {len(did)} added, {len(listed)} left")
        if part == "people":
            got = carry_people(v, path, identity, passwords=passwords)
            if got["added"]:                 # their site's group reaches the grants at once (1.6.13.4)
                sync_grants(v, actor, "cli", quiet=True)
            did, listed = got["added"], got["listed"]
            print(f"  people: {len(did)} added, {len(listed)} listed")
            if passwords and did:
                print(f"  {FIRST_SIGN_IN}")
        if part == "signin":
            got = carry_realm(config_dir, v, path, identity)
            did, listed = got["added"], got["listed"]
            print(f"  signin: the realm carried whole ({len(did) - 1} clients, providers and flows named above)")
            themes = carry_themes(v, path, identity) if manifest.get("themes") else {"added": [], "listed": []}
            did, listed = did + themes["added"], listed + themes["listed"]
            if themes["added"]:
                print(f"  signin: {len(themes['added'])} theme(s) carried")
        if part == "machines":
            got = carry_machines(v, path, identity)
            did, listed = got["added"], got["listed"]
            print(f"  machines: {len(listed)} still to join this domain")
        for what, why in listed:
            print(f"  left: {what} — {why}")
        out["left"][part] = len(listed)
        write_carry_record(config_dir, part, manifest, path, did, listed, set_up, work_dir)
        write_audit(actor, f"CARRY_OVER_{part.upper()}", f"file={os.path.basename(path)} made={manifest.get('made')} "
                    f"did={len(did)} left={len(listed)}")
    return dict(out, state="done", parts=parts)
