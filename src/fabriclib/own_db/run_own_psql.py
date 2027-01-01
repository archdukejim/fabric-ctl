import subprocess

from fabriclib.backup.postgres_login import postgres_login
from fabriclib.common.errors import ValidationError

CONTAINER = "postgres"
ROLE = "fabric_own"              # owns fabric's database; no password, so only the container's own socket lets it in
DB = "fabric"


def sql_text(value):
    """Purpose: a value as an SQL string literal (standard_conforming_strings, Postgres's default: a backslash is a
             backslash, and only the quote is doubled).
    Inputs:  value — str.
    Returns: str, quoted.
    Fails:   ValidationError for a NUL, which Postgres has no text for.
    Feeds:   theme/save_kept_theme, theme/read_kept_themes, theme/forget_theme."""
    if "\0" in value:
        raise ValidationError("a text holds a character the database cannot keep")
    return "'" + value.replace("'", "''") + "'"


def run_own_psql(sql, as_admin=False, db=DB, container=CONTAINER, timeout=20):
    """Purpose: SQL in fabric's own database (manual 1.9.8.16), with psql in the Postgres container over its own
             socket, the SQL on stdin: nothing of it is on a command line, and nothing listens for it on a network.
    Inputs:  sql — str; as_admin — True to connect as the role Postgres is administered with (making the role and the
             database); db — the database; container — Postgres's container; timeout — seconds.
    Returns: psql's output (str): tuples only, unaligned.
    Fails:   ValidationError "fabric's database: …" when Postgres does not run or answer in time, or refuses; OSError
             without docker.
    Feeds:   own_db/ensure_own_db, own_db/load_own_dump, own_db/dump_own_db,
             carryover/dump_themes, theme/read_kept_themes, theme/save_kept_theme, theme/forget_theme."""
    user = postgres_login()[0] if as_admin else ROLE
    try:
        res = subprocess.run(["docker", "exec", "-i", container, "psql", "-X", "-q", "-A", "-t", "-v",
                              "ON_ERROR_STOP=1", "-U", user, "-d", db], input=sql, capture_output=True,
                             encoding="utf-8", timeout=timeout)
    except subprocess.TimeoutExpired:
        raise ValidationError(f"fabric's database: Postgres did not answer in {timeout} seconds") from None
    if res.returncode != 0:
        lines = (res.stderr or res.stdout).strip().splitlines() or ["psql failed"]
        raise ValidationError("fabric's database: "
                              + next((ln for ln in lines if "ERROR" in ln or "FATAL" in ln), lines[-1]).strip())
    return res.stdout
