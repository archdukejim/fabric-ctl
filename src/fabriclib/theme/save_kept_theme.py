import json

from fabriclib.common.errors import ValidationError
from fabriclib.own_db.run_own_psql import run_own_psql, sql_text
from fabriclib.theme.check_theme import check_theme


def save_kept_theme(whose, name, theme, actor=""):
    """Purpose: a theme kept in fabric's database (manual 1.9.8.16), in place of the one before.
    Inputs:  whose — "mine" or "site"; name — the person's user name, or the site's name; theme — checked whole here;
             actor — who saves the site's.
    Returns: the theme as kept.
    Fails:   ValidationError: not a theme, no name, or the database's.
    Feeds:   agent/theme_routes, carryover/carry_themes."""
    theme = check_theme(theme)
    if not name or whose not in ("mine", "site"):
        raise ValidationError("a theme belongs to a person or a site")
    value = sql_text(json.dumps(theme, sort_keys=True))
    if whose == "mine":
        run_own_psql(f"INSERT INTO person_theme (person, theme) VALUES ({sql_text(name.lower())}, {value}) "
                     "ON CONFLICT (person) DO UPDATE SET theme = excluded.theme, saved_at = now();")
    else:
        run_own_psql(f"INSERT INTO site_theme (site, theme, saved_by) VALUES ({sql_text(name)}, {value}, "
                     f"{sql_text(actor)}) ON CONFLICT (site) DO UPDATE SET theme = excluded.theme, saved_at = now(), "
                     "saved_by = excluded.saved_by;")
    return theme
