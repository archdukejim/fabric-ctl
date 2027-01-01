from fabriclib.own_db.run_own_psql import run_own_psql, sql_text


def forget_theme(person):
    """Purpose: a person's own theme removed (manual 1.9.8.16): they use the site's again, or they are
             being removed and a later person of their name must not get it.
    Inputs:  person — the user name.
    Returns: None (none kept is no error).
    Fails:   ValidationError from run_own_psql.
    Feeds:   agent/theme_routes, directory/remove_person."""
    run_own_psql(f"DELETE FROM person_theme WHERE person = {sql_text(person.lower())};")
