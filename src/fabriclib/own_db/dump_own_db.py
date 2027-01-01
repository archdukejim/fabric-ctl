import os
import subprocess

from fabriclib.backup.postgres_login import postgres_login
from fabriclib.common.errors import ValidationError
from fabriclib.own_db.run_own_psql import CONTAINER, DB, run_own_psql

NAME = "fabric.pgdump"


def dump_own_db(dest_dir):
    """Purpose: fabric's own database dumped while it runs, beside Keycloak's in an online bundle's `signin` section
             (manual 1.3.7.4, 1.9.8.16).
    Inputs:  dest_dir — the section's dump folder (it exists, 0700).
    Returns: the dump's path (0600), or None when this install has no such database yet.
    Fails:   ValidationError when Postgres does not answer or pg_dump fails; OSError writing.
    Feeds:   backup/backup_plan."""
    if not run_own_psql(f"SELECT 1 FROM pg_database WHERE datname = '{DB}';", as_admin=True, db="postgres").strip():
        return None
    path = os.path.join(dest_dir, NAME)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as out:
        res = subprocess.run(["docker", "exec", CONTAINER, "pg_dump", "-U", postgres_login()[0], "-Fc", DB], stdout=out,
                             stderr=subprocess.PIPE, timeout=600)
    if res.returncode != 0:
        os.remove(path)
        raise ValidationError(f"fabric's database could not be dumped: {res.stderr.decode(errors='replace')[-300:]}")
    return path
