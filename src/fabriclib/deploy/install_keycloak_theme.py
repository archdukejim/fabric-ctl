import os

from fabriclib.common.copy_tree_with_perms import copy_tree_with_perms
from fabriclib.common.service_user import service_user


def install_keycloak_theme(paths, final_vars):
    """Purpose: install fabric's sign-in page (manual 1.6.3.21) where Keycloak's container reads it,
             <base>/keycloak/themes/fabric (mounted read-only): root's files, readable by Keycloak's group.
    Inputs:  paths — deploy_paths() (base, render); final_vars — rendered settings (service_users.keycloak).
    Returns: True if a file changed (Keycloak reads a theme once, at its start: it must restart).
    Fails:   OSError from creating folders or copying.
    Feeds:   apply_deployment."""
    gid = service_user(final_vars, "keycloak")[1]
    return copy_tree_with_perms(os.path.join(paths["render"], "keycloak/themes"),
                                os.path.join(paths["base"], "keycloak/themes"), 0, gid, 0o640, 0o750)
