import json
import os

from fabriclib.carryover.carry_request import carry_request
from fabriclib.directory.constants import DIRECTORY_ADMINS
from fabriclib.keycloak.fabric_groups import fabric_groups

FOLDER = "carry-over"
NAME = "people.json"


def settings_groups(v):
    """Purpose: the groups the settings make (ldap_groups, with or without a role bundle): every install makes its
             own from its settings, so the carry-over never exports them as an admin's, and puts people back into
             them.
    Inputs:  v — vars (ldap_groups).
    Returns: sorted list of names, without the Directory Administrators' (a tier's group, never carried).
    Fails:   KeyError for an ldap_groups entry without a name.
    Feeds:   dump_people, carryover/carry_people."""
    return sorted(({g["name"] for g in v.get("ldap_groups") or []} | fabric_groups(v)) - {DIRECTORY_ADMINS})


def dump_people(v, dest_dir, request=carry_request):
    """Purpose: the domain's people and the admins' own groups written for a bundle's `directory` section while the
             DC runs (manual 1.3.7.NEW-file): what the carry-over's `people` part reads. The file holds each
             password's hash, as the DC's database in the same section does: it is written root-only into the
             RAM folder the section is packed from, and nowhere else.
    Inputs:  v — vars (ldap_groups: the groups the settings make); dest_dir — the section's dump folder (made;
             0700); request — the call to the DC (tests).
    Returns: the file's path: <dest_dir>/carry-over/people.json (0600).
    Fails:   ValidationError when the DC does not answer or refuses; OSError.
    Feeds:   backup/make_backup."""
    data = request({"op": "export", "bundles": settings_groups(v)})
    folder = os.path.join(dest_dir, FOLDER)
    os.makedirs(folder, mode=0o700, exist_ok=True)
    os.chmod(dest_dir, 0o700)
    path = os.path.join(folder, NAME)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f)
    return path
