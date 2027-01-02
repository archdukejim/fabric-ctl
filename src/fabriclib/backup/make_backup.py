import os
import shutil
import time

import yaml

from fabriclib.backup.backup_lock import backup_lock
from fabriclib.backup.backup_plan import DUMPS, backup_plan
from fabriclib.backup.check_backup_space import check_backup_space
from fabriclib.backup.make_bundle import FOLDER, make_bundle
from fabriclib.backup.read_build import read_build
from fabriclib.backup.section_paths import section_paths
from fabriclib.backup.sections import ORDER
from fabriclib.carryover.dump_machines import dump_machines
from fabriclib.carryover.dump_people import dump_people
from fabriclib.carryover.dump_plan import dump_plan
from fabriclib.carryover.dump_realm import dump_realm
from fabriclib.carryover.dump_themes import dump_themes
from fabriclib.carryover.parts import BUILT
from fabriclib.common.console import info, ok
from fabriclib.common.errors import ValidationError
from fabriclib.common.write_audit import write_audit
from fabriclib.federation.common.load_registry import load_registry
from fabriclib.ipam.kept_plan_subnets import kept_plan_subnets
from fabriclib.pki.common.cert_fingerprint import cert_fingerprint
from fabriclib.secrets.export_secrets import export_secrets
from fabriclib.secrets.secrets_in_openbao import secrets_in_openbao
from fabriclib.setup.stop_for_copy import stop_for_copy

PACKAGED = "/usr/lib/fabricctl/fabric"


def _linked(path):
    """Purpose: whether the install has linked sites (an upstream, or sites joined to it), for the manifest: a
             restore to another address refuses then (check_changes).
    Inputs:  path — its federation.yaml.
    Returns: True or False (no file, or one that does not parse: False).
    Fails:   never.
    Feeds:   _meta."""
    try:
        links = load_registry(path)
    except (OSError, yaml.YAMLError):
        return False
    return bool(links.get("upstream") or links.get("sites"))


def _root_fingerprint(base):
    """Purpose: the fingerprint of the install's root CA certificate, for the manifest (a carry-over's `pki` part
             checks the CA it unpacks against it, manual 1.3.7.17).
    Inputs:  base — install root.
    Returns: "AA:BB:…", or "" when there is no CA (or its certificate cannot be read).
    Fails:   never.
    Feeds:   _meta."""
    try:
        with open(os.path.join(base, "stepca", "data", "certs", "root_ca.crt")) as f:
            return cert_fingerprint(f.read())
    except (OSError, UnicodeDecodeError):
        return ""


def _meta(base, v, method, only=None):
    """Purpose: the manifest's description of the install (manual 1.3.7.2).
    Inputs:  base — install root; v — vars; method — "cold" or "online"; only — the sections packed, when not all.
    Returns: dict: fabric_version and commit (the install's BUILD, else the package's), domain, host_ip, lan_cidr,
             lan_gateway, dns_server, base, method, linked (whether it has linked sites, 2.1.1.77); fabric_subnet and
             plan_subnets (the plan this site last read, for a restore's collision checks, 2.1.1.107); only (sorted),
             for a bundle of some sections, which a whole restore refuses; ad_domain, ca_fingerprint and carry_over
             (the carry-over's parts a whole bundle can feed, 1.3.7.17; not in a bundle of some sections).
    Fails:   never (an unknown version is "?").
    Feeds:   make_backup."""
    build = read_build(os.path.join(base, "fabric"))
    if build["version"] == "?":
        build = read_build(PACKAGED)
    return {"fabric_version": build["version"], "commit": build["commit"],
            "domain": v.get("domain"), "host_ip": v.get("host_ip"), "lan_cidr": v.get("lan_cidr"),
            "lan_gateway": v.get("lan_gateway"), "dns_server": v.get("dns_server"), "base": base, "method": method,
            "fabric_subnet": v.get("fabric_subnet") or "10.255.0.0/24", "plan_subnets": kept_plan_subnets(),
            "linked": _linked(os.path.join(base, "fabric", "config", "federation.yaml")),
            "ad_domain": v.get("ad_domain"), "ca_fingerprint": _root_fingerprint(base),
            **({"only": sorted(only)} if only else {"carry_over": list(BUILT)})}


def make_backup(base, v, secrets_file, kind, method, passphrase=None, public_key=None, actor="root", source="cli",
                folder=FOLDER, only=None):
    """Purpose: make one bundle of the install (manual 1.3.7.4): online while fabric runs (by hand, scheduled), or
             cold (uninstall, reinstall: fabric stopped and proven stopped). Either way fabric's secrets are read out of
             OpenBao into RAM and packed in the secrets section, for the restore's setup, and a whole bundle's
             directory and signin sections gain the people, plan and realm files a carry-over reads (dump_people,
             dump_plan, dump_realm), taken before any stop. One at
             a time, with room for it checked first, and audited either way.
    Inputs:  base — install root; v — vars.yaml dict; secrets_file — fabric-secrets.yml's path; kind — bundle kind;
             method — "online" or "cold"; passphrase / public_key — exactly one (make_bundle); actor, source — who
             (audit); folder — the backups folder; only — the sections to pack (the others empty), or None for all.
    Returns: the bundle's path. Cold: fabric is left stopped (the uninstall that follows removes it).
    Fails:   ValidationError: another backup or restore running, too little disk, a dump or the stop failing, age;
             audited as BACKUP_FAILED, and nothing is left behind (RAM dumps removed, no partial bundle).
    Feeds:   run_backup_command, fabric-backup.service, the agent's backup route, run_uninstall_command,
             run_reinstall_command."""
    started = time.time()
    try:
        with backup_lock("a backup"):
            paths = [p for s in ORDER if only is None or s in only for p, _ in section_paths(s, base, v)]
            check_backup_space(folder, paths)
            shutil.rmtree(DUMPS, ignore_errors=True)
            os.makedirs(DUMPS, mode=0o700)
            try:
                # fabric's own secrets read out of OpenBao, cold or online: a restore's setup needs them before OpenBao
                # runs again (an online bundle's vault snapshot loads only after; found by the sandbox, 2026-11-23)
                if (only is None or "secrets" in only) and secrets_in_openbao(secrets_file):
                    export_secrets(secrets_file, os.path.join(DUMPS, "secrets", "fabric-secrets.yml"))
                meta = _meta(base, v, method, only)
                if only is None:
                    # the carry-over's people (1.3.7.17), read while the DC still runs; a bundle is made
                    # without them when it does not answer, and its manifest then does not name the part
                    try:
                        if not os.path.isdir(os.path.join(base, "samba", "data")):
                            raise ValidationError("no domain is installed")
                        dump_people(v, os.path.join(DUMPS, "directory"))
                    except ValidationError as exc:
                        meta["carry_over"] = [p for p in meta["carry_over"] if p != "people"]
                        info(f"the bundle holds no people for a carry-over: {exc}")
                    try:                     # the site's address plan, which lives in the directory (1.10.4.4)
                        if not os.path.isdir(os.path.join(base, "samba", "data")):
                            raise ValidationError("no domain is installed")
                        dump_plan(v, os.path.join(DUMPS, "directory"))
                    except ValidationError as exc:
                        meta["carry_over"] = [p for p in meta["carry_over"] if p != "plan"]
                        info(f"the bundle holds no address plan for a carry-over: {exc}")
                    try:                     # the joined machines, as a list (2.1.3.14)
                        if not os.path.isdir(os.path.join(base, "samba", "data")):
                            raise ValidationError("no domain is installed")
                        dump_machines(v, os.path.join(DUMPS, "directory"))
                    except ValidationError as exc:
                        meta["carry_over"] = [p for p in meta["carry_over"] if p != "machines"]
                        info(f"the bundle holds no list of machines for a carry-over: {exc}")
                    try:
                        if not v.get("install_keycloak"):
                            raise ValidationError("single sign-on is not installed")
                        dump_realm(v, os.path.join(DUMPS, "signin"))
                    except ValidationError as exc:
                        meta["carry_over"] = [p for p in meta["carry_over"] if p != "signin"]
                        info(f"the bundle holds no realm for a carry-over: {exc}")
                    try:                     # people's themes and the site's, beside it (1.9.8.16)
                        if v.get("install_keycloak"):
                            dump_themes(os.path.join(DUMPS, "signin"))
                            meta["themes"] = True
                    except ValidationError as exc:
                        info(f"the bundle holds no themes for a carry-over: {exc}")
                if method == "cold":
                    info("stopping fabric for a consistent copy")
                    stop_for_copy(base)
                plan = backup_plan(base, v, method, only=only)
                # what was read before the stop is packed with its section
                for held in ("secrets", "directory", "signin"):
                    if os.path.isdir(os.path.join(DUMPS, held)):
                        plan = [(s, p, os.path.join(DUMPS, held) if s == held else x, a)
                                for s, p, x, a in plan]
                path = make_bundle(plan, v.get("hostname") or "fabric", meta, kind,
                                   passphrase=passphrase, public_key=public_key, folder=folder)
            finally:
                shutil.rmtree(DUMPS, ignore_errors=True)
    except ValidationError as exc:
        write_audit(actor, "BACKUP_FAILED", f"kind={kind} method={method}: {exc}", source=source)
        raise
    size = os.path.getsize(path)
    write_audit(actor, "BACKUP_MADE", f"kind={kind} method={method} file={os.path.basename(path)} size={size} "
                f"seconds={int(time.time() - started)}", source=source)
    ok(f"backup written: {path} ({size // 2**20} MiB, root only)")
    return path
