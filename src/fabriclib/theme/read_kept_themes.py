import json

from fabriclib.own_db.run_own_psql import run_own_psql, sql_text


def read_kept_themes(site, person=None):
    """Purpose: the themes fabric's database keeps for a site and a person (manual 1.9.8.16).
    Inputs:  site — site_name; person — a user name, or None for the site's alone.
    Returns: {"site": theme or None, "mine": theme or None}: None when none was saved.
    Fails:   ValidationError from run_own_psql; ValueError when a row is not JSON (never: the column is jsonb).
    Feeds:   own_db/settle_own_db, agent/theme_cache."""
    sql = f"SELECT 'site', theme FROM site_theme WHERE site = {sql_text(site)};\n"
    if person:
        sql += f"SELECT 'mine', theme FROM person_theme WHERE person = {sql_text(person.lower())};\n"
    out = {"site": None, "mine": None}
    for line in run_own_psql(sql).splitlines():
        whose, _, theme = line.partition("|")
        if whose in out:
            out[whose] = json.loads(theme)
    return out
