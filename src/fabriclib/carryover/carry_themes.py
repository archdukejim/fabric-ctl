import json
import os
import shutil
import tempfile

from fabriclib.backup.backup_plan import DUMPS
from fabriclib.backup.open_section import open_section
from fabriclib.carryover.dump_people import FOLDER
from fabriclib.carryover.dump_themes import NAME
from fabriclib.common.errors import ValidationError
from fabriclib.directory.list_people import list_people
from fabriclib.theme.check_theme import check_theme
from fabriclib.theme.publish_site_theme import publish_site_theme
from fabriclib.theme.read_kept_themes import read_kept_themes
from fabriclib.theme.save_kept_theme import save_kept_theme

PACKED = os.path.join(DUMPS, "signin", FOLDER, NAME).lstrip("/")        # as the signin section packs it


def _read(path, identity, scratch_root):
    """Purpose: the bundle's themes, unpacked into RAM, read and removed.
    Inputs:  path — the bundle; identity — its private key; scratch_root — where the scratch folder is made.
    Returns: {"site", "people"}.
    Fails:   ValidationError: a wrong key, a section cut short, no such file in the bundle; OSError.
    Feeds:   carry_themes."""
    scratch = tempfile.mkdtemp(prefix="fabric-carry-over-", dir=scratch_root)
    try:
        open_section(path, "signin", identity, dest=scratch, only=[PACKED])
        with open(os.path.join(scratch, PACKED), encoding="utf-8") as f:
            return json.load(f)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def carry_themes(v, path, identity, dry=False, people=list_people, scratch_root="/run"):
    """Purpose: the themes of the old install, carried with the `signin` part (manual 1.3.7.17, 1.9.8.16): the
             site's, and those of each person this install has. A theme saved here already is kept. Only for a bundle
             whose manifest says it holds them ("themes"): one made before 0.12.0 does not.
    Inputs:  v — this install's vars; path — the bundle; identity — its private key; dry — True to change nothing;
             people — list_people (tests); scratch_root — where the scratch folder is made (tests).
    Returns: {"added": [str], "listed": [(what, why)]}.
    Fails:   ValidationError from the bundle, the directory or the database; OSError.
    Feeds:   carryover/carry_over, carryover/plan_carry_over."""
    held, out = _read(path, identity, scratch_root), {"added": [], "listed": []}
    if not (held.get("site") or held.get("people")):
        return out
    here = {p["uid"].lower() for p in people(v)["users"]}
    todo = ([("site", v["site_name"], "the site theme", held["site"])] if held.get("site") else []) + [
        ("mine", name, f"{name}'s console theme", theme) for name, theme in sorted((held.get("people") or {}).items())]
    for whose, name, what, theme in todo:
        try:
            theme = check_theme(theme)
        except ValidationError as exc:
            out["listed"].append((what, f"not a theme this release knows: {exc}"))
            continue
        if whose == "mine" and name.lower() not in here:
            out["listed"].append((what, "they are not in this domain"))
            continue
        if read_kept_themes(v["site_name"], name if whose == "mine" else None)[whose]:
            out["listed"].append((what, "one is saved here already"))
            continue
        out["added"].append(what)
        if not dry:
            save_kept_theme(whose, name, theme, "carry-over")
            if whose == "site":
                publish_site_theme(v, theme)
    return out
