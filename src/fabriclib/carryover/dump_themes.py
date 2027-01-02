import json
import os

from fabriclib.carryover.dump_people import FOLDER
from fabriclib.own_db.run_own_psql import run_own_psql

NAME = "themes.json"


def dump_themes(dest_dir):
    """Purpose: every theme fabric's database keeps, for a carry-over to another install (manual 1.3.7.17, 1.9.8.16),
             beside the realm in a bundle's `signin` section.
    Inputs:  dest_dir — the section's dump folder (made; 0700).
    Returns: the file's path: <dest_dir>/carry-over/themes.json (0600): {"site": theme or None, "people": {user name:
             theme}}.
    Fails:   ValidationError when the database does not answer or this install has none yet; OSError.
    Feeds:   backup/make_backup."""
    out = {"site": None, "people": {}}
    for line in run_own_psql("SELECT 'site', '', theme FROM site_theme ORDER BY saved_at DESC LIMIT 1;\n"
                             "SELECT 'person', person, theme FROM person_theme ORDER BY person;").splitlines():
        kind, name, theme = line.split("|", 2)
        if kind == "site":
            out["site"] = json.loads(theme)
        else:
            out["people"][name] = json.loads(theme)
    folder = os.path.join(dest_dir, FOLDER)
    os.makedirs(folder, mode=0o700, exist_ok=True)
    os.chmod(dest_dir, 0o700)
    path = os.path.join(folder, NAME)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(out, f)
    return path
