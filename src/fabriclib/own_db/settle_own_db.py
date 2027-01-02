from fabriclib.own_db.ensure_own_db import ensure_own_db
from fabriclib.own_db.load_own_dump import load_own_dump
from fabriclib.theme.publish_site_theme import publish_site_theme
from fabriclib.theme.read_kept_themes import read_kept_themes


def settle_own_db(v, config_dir):
    """Purpose: fabric's own database as this release wants it, a restored bundle's dump loaded, and the pages nginx
             serves in the site theme it holds (manual 1.9.8.16). Idempotent.
    Inputs:  v — vars (site_name, deploy_base_dir, service_users); config_dir — fabric's config folder.
    Returns: [str]: what was done, for a person ([] when all was as wanted).
    Fails:   ValidationError from the database; OSError writing the pages' files.
    Feeds:   setup/start_services, deploy/apply_deployment, backup/restore_section."""
    done = ensure_own_db()
    said = ["fabric's own database made"] if done["made"] else []
    if load_own_dump(config_dir):
        said.append("fabric's own database from the backup bundle (1.3.7.6)")
        done = ensure_own_db()                      # an older bundle's tables brought up to this release's
    if done["steps"] and not done["made"]:
        said.append(f"fabric's own database: schema step(s) {', '.join(map(str, done['steps']))}")
    if publish_site_theme(v, read_kept_themes(v["site_name"])["site"]):
        said.append("the site theme on the pages fabric serves")
    return said
