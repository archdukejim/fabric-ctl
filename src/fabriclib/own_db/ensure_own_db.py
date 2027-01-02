from fabriclib.common.errors import ValidationError
from fabriclib.own_db.run_own_psql import DB, ROLE, run_own_psql
from fabriclib.own_db.schema_steps import STEPS


def _make():
    """Purpose: the role and the database, each made when it is not there; no other role may connect.
    Inputs:  none.
    Returns: True when the database was made now.
    Fails:   ValidationError from run_own_psql.
    Feeds:   ensure_own_db."""
    there = run_own_psql(f"SELECT 1 FROM pg_database WHERE datname = '{DB}';", as_admin=True, db="postgres").strip()
    run_own_psql(f"""DO $$ BEGIN
                       IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{ROLE}') THEN
                           CREATE ROLE {ROLE} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
                       END IF;
                     END $$;""", as_admin=True, db="postgres")
    if not there:
        run_own_psql(f"CREATE DATABASE {DB} OWNER {ROLE};", as_admin=True, db="postgres")
    run_own_psql(f"REVOKE CONNECT ON DATABASE {DB} FROM PUBLIC; GRANT CONNECT ON DATABASE {DB} TO {ROLE};",
                 as_admin=True, db="postgres")
    return not there


def ensure_own_db(steps=STEPS):
    """Purpose: fabric's own database (manual 1.9.8.16): its role, the database and every schema step this
             release has. Run by each setup and apply: a fresh install and an upgrade take the same path, and one that
             has everything changes nothing.
    Inputs:  steps — the schema's steps (tests).
    Returns: {"made": whether the database was made now, "steps": [the numbers of the steps run now]}.
    Fails:   ValidationError: Postgres not answering; a step that fails (it leaves nothing of itself, and
             the ones before it stay); a database with more steps than this release knows (a newer fabric's).
    Feeds:   own_db/settle_own_db."""
    made = _make()
    run_own_psql("CREATE TABLE IF NOT EXISTS schema_step (step int PRIMARY KEY, run_at timestamptz NOT NULL DEFAULT "
                 "now());")
    last = int(run_own_psql("SELECT coalesce(max(step), 0) FROM schema_step;").strip() or 0)
    if last > len(steps):
        raise ValidationError(f"fabric's database is a newer fabric's (its step {last}, this release knows "
                              f"{len(steps)}): install that release again, or restore a backup this one made")
    ran = []
    for number in range(last + 1, len(steps) + 1):
        run_own_psql(f"BEGIN;\n{steps[number - 1]}\nINSERT INTO schema_step (step) VALUES ({number});\nCOMMIT;")
        ran.append(number)
    return {"made": made, "steps": ran}
