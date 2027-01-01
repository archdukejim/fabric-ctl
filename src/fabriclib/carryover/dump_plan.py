import json
import os

from fabriclib.carryover.dump_people import FOLDER
from fabriclib.ipam.common.site_plan import site_plan
from fabriclib.ipam.read_plan import read_plan

NAME = "plan.json"


def dump_plan(v, dest_dir, read=read_plan):
    """Purpose: this site's address plan written for a bundle's `directory` section while the DC runs (manual
             1.3.7.NEW-file): what the carry-over's `plan` part reads. The plan lives in the directory
             (1.10.4.4), so it is read as every read of it is, by the DC's agent account. No secret is in it.
    Inputs:  v — vars (site_name, dc_name); dest_dir — the section's dump folder (made; 0700); read — the read of
             the plan (tests).
    Returns: the file's path: <dest_dir>/carry-over/plan.json (0600), holding {"site", "plan" (site_plan's)}.
    Fails:   ValidationError when the DC does not answer or refuses; OSError.
    Feeds:   backup/make_backup."""
    site = v["site_name"]
    data = {"site": site, "plan": site_plan(read(v, of=site), site)}
    folder = os.path.join(dest_dir, FOLDER)
    os.makedirs(folder, mode=0o700, exist_ok=True)
    os.chmod(dest_dir, 0o700)
    path = os.path.join(folder, NAME)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f)
    return path
