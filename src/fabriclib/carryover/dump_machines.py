import json
import os

from fabriclib.carryover.dump_people import FOLDER
from fabriclib.directory.list_machines import list_machines

NAME = "machines.json"
HOSTS = "fabric-hosts"          # the folder of fabric's own hosts (1.6.11.11): rebuilt with the install, never listed


def dump_machines(v, dest_dir, read=list_machines):
    """Purpose: the domain's joined machines written for a bundle's `directory` section while the DC runs (manual
             1.3.7.17, decision 2.1.3.14): what the carry-over's `machines` part reads. A list of names, read
             as the console's Computers page reads it, by the DC's agent account. No secret is in it; fabric's
             own hosts are left out.
    Inputs:  v — vars (site_name, dc_name); dest_dir — the section's dump folder (made; 0700); read — the read of
             the machines (tests).
    Returns: the file's path: <dest_dir>/carry-over/machines.json (0600), holding {"machines": [{"name", "dns",
             "os", "type", "folder"}]} sorted by name.
    Fails:   ValidationError when the DC does not answer or refuses; OSError.
    Feeds:   backup/make_backup."""
    found = [{k: str(m.get(k) or "") for k in ("name", "dns", "os", "type", "folder")} for m in read(v)
             if str(m.get("folder") or "").split("/")[0] != HOSTS]
    folder = os.path.join(dest_dir, FOLDER)
    os.makedirs(folder, mode=0o700, exist_ok=True)
    os.chmod(dest_dir, 0o700)
    path = os.path.join(folder, NAME)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"machines": sorted(found, key=lambda m: m["name"])}, f)
    return path
