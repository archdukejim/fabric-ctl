import os
import shutil
import tempfile

import yaml

from fabriclib.backup.open_section import open_section
from fabriclib.common.errors import ValidationError

DUMPED = "run/fabric/backup/dumps/secrets/fabric-secrets.yml"      # backup_plan.DUMPS, as a section packs it


def _load(path):
    """Purpose: one YAML file of the source.
    Inputs:  path — the file.
    Returns: dict ({} for an empty file), or None when there is no such file.
    Fails:   ValidationError when it is not a YAML map.
    Feeds:   read_source."""
    if not os.path.exists(path):
        return None
    with open(path) as f:
        try:
            data = yaml.safe_load(f) or {}
        except yaml.YAMLError as exc:
            raise ValidationError(f"the source's {os.path.basename(path)} is not YAML: "
                                  f"{str(exc).splitlines()[0]}") from None
    if not isinstance(data, dict):
        raise ValidationError(f"the source's {os.path.basename(path)} holds no settings")
    return data


def read_source(path, identity, manifest, secrets=True, scratch_root="/run"):
    """Purpose: what the carry-over's parts read from a bundle besides folders (manual 1.3.7.NEW-file): the source's
             vars.yaml, and fabric's own secrets as every bundle packs them readable (its config folder's file, or
             the copy read out of OpenBao when the bundle was made). Unpacked into RAM, read, removed.
    Inputs:  path — the bundle (check_source passed it); identity — the bundle's private key; manifest — its
             manifest (base); secrets — False to leave the secrets unread (a plan); scratch_root — where the
             scratch folder is made (tests).
    Returns: (vars, secrets): two dicts; secrets is None when not read, {} when the bundle holds none.
    Fails:   ValidationError: a wrong key, a section cut short (open_section), no vars.yaml in the bundle, a file
             that is not YAML; OSError.
    Feeds:   carryover/run_carry_over_command."""
    config = os.path.join(str(manifest.get("base") or "/opt").strip("/"), "fabric", "config")
    scratch = tempfile.mkdtemp(prefix="fabric-carry-over-", dir=scratch_root)
    try:
        open_section(path, "settings", identity, dest=scratch, only=[config])
        old = _load(os.path.join(scratch, config, "vars.yaml"))
        if old is None:
            raise ValidationError("the bundle's settings hold no vars.yaml")
        if not secrets:
            return old, None
        held = _load(os.path.join(scratch, config, "fabric-secrets.yml"))
        if held is None:
            try:
                open_section(path, "secrets", identity, dest=scratch, only=[DUMPED])
            except ValidationError:
                pass                              # a bundle of an install that kept no secrets yet
            held = _load(os.path.join(scratch, DUMPED))
        return old, held or {}
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
