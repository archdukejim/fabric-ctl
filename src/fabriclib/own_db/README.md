# fabriclib/own_db

fabric's own database, in the Postgres that Keycloak uses (manual
[1.9.8](../../../docs/volume_1_description_and_architecture/1.9.8-federation-on-ad.md), 1.9.8.16; decision 2.1.9.14).
What is kept in it belongs to its own feature's folder: `../theme/`.

| File | What |
|---|---|
| `run_own_psql.py` | SQL over the container's own socket, on stdin, as the database's own role; a text as an SQL literal |
| `schema_steps.py` | The tables, as numbered steps that run once each |
| `ensure_own_db.py` | The role, the database and the steps an install lacks; a newer release's database refused |
| `dump_own_db.py` | Its dump, for an online backup |
| `load_own_dump.py` | That dump loaded once, after a restore |
| `settle_own_db.py` | All of it in order, at each setup and apply, then the site theme on the pages nginx serves |
| `__init__.py` | Empty; makes `own_db` a package |
