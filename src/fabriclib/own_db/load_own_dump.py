import os
import subprocess

from fabriclib.backup.postgres_login import postgres_login
from fabriclib.backup.restore_pending import read_restore_pending, write_restore_pending
from fabriclib.common.errors import ValidationError
from fabriclib.own_db.run_own_psql import CONTAINER, DB, ROLE, run_own_psql

PENDING = "own_db"                  # its key in restore-pending.json


def load_own_dump(config_dir):
    """Purpose: once Postgres runs after an online bundle's restore: fabric's own database loaded from its dump (manual
             1.3.7.6, 1.9.8.16), its objects made as its own role.
    Inputs:  config_dir — fabric's config folder. The database is there (ensure_own_db).
    Returns: True when a dump was loaded, False when none was pending (a bundle made before fabric had this database).
    Fails:   ValidationError when pg_restore fails (the dump stays pending); OSError reading it.
    Feeds:   own_db/settle_own_db."""
    pending = read_restore_pending(config_dir)
    dump = pending.get(PENDING)
    if not dump:
        return False
    # emptied first, not --clean: a table a later release added is not in an older dump, and would stay beside it
    run_own_psql(f"DROP SCHEMA public CASCADE; CREATE SCHEMA public AUTHORIZATION {ROLE};", as_admin=True)
    with open(dump, "rb") as f:
        res = subprocess.run(["docker", "exec", "-i", CONTAINER, "pg_restore", "-U", postgres_login()[0], "-d", DB,
                              "--no-owner", f"--role={ROLE}", "--single-transaction"],
                             stdin=f, capture_output=True, timeout=600)
    if res.returncode != 0:
        raise ValidationError("fabric's database could not be restored: "
                              + res.stderr.decode(errors="replace")[-300:])
    pending.pop(PENDING)
    write_restore_pending(config_dir, pending)
    os.remove(dump)
    return True
