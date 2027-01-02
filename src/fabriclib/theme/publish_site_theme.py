import json
import os

from fabriclib.common.service_user import service_user
from fabriclib.common.write_file_if_changed import write_file_if_changed
from fabriclib.theme.check_theme import check_theme
from fabriclib.theme.new_theme import new_theme
from fabriclib.theme.site_theme_files import COPY, read_site_theme_copy, site_theme_files


def publish_site_theme(v, theme):
    """Purpose: the site theme put on the pages (manual 1.8.6.16, 1.4.2.8): its copy on the host, which the next apply
             renders from, then the two files nginx serves, each replaced whole. Nothing restarts.
    Inputs:  v — vars (deploy_base_dir, service_users.nginx); theme — the site's; None: none was ever saved.
    Returns: True when a file changed.
    Fails:   ValidationError when the theme is not one; OSError writing.
    Feeds:   own_db/settle_own_db, agent/theme_routes."""
    config = os.path.join(v["deploy_base_dir"], "fabric", "config")
    copy = os.path.join(config, COPY)
    if theme is None:
        if read_site_theme_copy(config) is None:
            return False                            # as fabric ships it: nothing to put back
        os.remove(copy)
        theme, changed = new_theme("Sandstone"), True
    else:
        theme = check_theme(theme)
        changed = write_file_if_changed(copy, json.dumps(theme, sort_keys=True) + "\n", 0o644)
    shared, (uid, gid) = os.path.join(v["deploy_base_dir"], "nginx", "www", "shared"), service_user(v, "nginx")
    for name, text in site_theme_files(theme).items():
        changed |= write_file_if_changed(os.path.join(shared, name), text, 0o644, uid, gid)
    return changed
