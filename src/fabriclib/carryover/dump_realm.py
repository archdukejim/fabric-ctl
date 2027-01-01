import os
import subprocess

from fabriclib.carryover.dump_people import FOLDER
from fabriclib.common.errors import ValidationError

NAME = "realm.json"
INSIDE = "/tmp/fabric-carry-over"          # in Keycloak's container: its /tmp, a tmpfs (RAM)
# beside the running server the export's own management interface takes another port (spike Q21)
PORT = "9009"


def dump_realm(v, dest_dir, run=subprocess.run):
    """Purpose: Keycloak's own export of fabric's realm, without its users, written for a bundle's `signin` section
             while Keycloak runs (manual 1.3.7.NEW-file, 1.3.7.16.2; spike Q21): every client with its secret,
             the roles, flows, identity providers and signing keys, as the carry-over's `signin` part reads
             them. Made by `kc.sh export` inside the container, into its RAM folder, read back over stdout and
             removed there; written here root-only into the RAM folder the section is packed from.
    Inputs:  v — vars (webui_realm, else domain: the realm's name); dest_dir — the section's dump folder (made;
             0700); run — subprocess.run (tests).
    Returns: the file's path: <dest_dir>/carry-over/realm.json (0600).
    Fails:   ValidationError when Keycloak is not running or its export fails (the exit status only: its output
             is never repeated); OSError; subprocess.TimeoutExpired after 10 minutes.
    Feeds:   backup/make_backup."""
    realm = v.get("webui_realm") or v["domain"]
    try:
        res = run(["docker", "exec", "-e", f"KC_HTTP_MANAGEMENT_PORT={PORT}", "keycloak", "/opt/keycloak/bin/kc.sh",
                   "export", "--optimized", "--realm", realm, "--users", "skip", "--dir", INSIDE],
                  capture_output=True, timeout=600)
        if res.returncode != 0:
            raise ValidationError(f"Keycloak's export of the realm failed (exit {res.returncode}; is it running?)")
        out = run(["docker", "exec", "keycloak", "cat", f"{INSIDE}/{realm}-realm.json"], capture_output=True,
                  timeout=120)
        if out.returncode != 0 or not out.stdout.lstrip().startswith(b"{"):
            raise ValidationError("Keycloak's export of the realm wrote no realm file")
    finally:
        run(["docker", "exec", "keycloak", "rm", "-rf", INSIDE], capture_output=True, timeout=60)
    folder = os.path.join(dest_dir, FOLDER)
    os.makedirs(folder, mode=0o700, exist_ok=True)
    os.chmod(dest_dir, 0o700)
    path = os.path.join(folder, NAME)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(out.stdout)
    return path
