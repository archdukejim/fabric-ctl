import os

from fabriclib.common.ensure_dir import ensure_dir
from fabriclib.common.service_user import service_user
from fabriclib.common.write_file_if_changed import write_file_if_changed


def write_gate_files(v, secrets, jinja_env):
    """Purpose: the sign-in gate's files (manual 1.8.10.9): its settings, its error page, its secrets and the fabric
             root CA it checks Keycloak with, in <deploy base>/apps-auth.
    Inputs:  v — rendered settings (deploy_base_dir, service_users.appsauth, the template's names); secrets —
             apps_oidc_secret, apps_cookie_secret; jinja_env — the templates (apps-auth/oauth2-proxy.cfg.j2 and
             error.html.j2).
    Returns: True when a file changed (the gate restarts to read it).
    Fails:   KeyError when a secret is missing; OSError from writing; jinja2 errors from the template.
    Feeds:   proxy/sync_apps_gate (an apps Apply), deploy/deploy_optional_parts (every apply).
    Notes:   the folder is root:<gate's group> 0750 and the settings 0640, readable by the gate alone; secrets.env is
             root 0600 (Docker reads it, the container gets its values in its environment). Without the root CA yet
             (no PKI) the gate's CA file is left as it is."""
    base = str(v.get("deploy_base_dir") or "/opt")
    _, gid = service_user(v, "appsauth")
    folder = os.path.join(base, "apps-auth")
    ensure_dir(folder, 0o750, 0, gid)
    changed = write_file_if_changed(os.path.join(folder, "oauth2-proxy.cfg"),
                                    jinja_env.get_template("apps-auth/oauth2-proxy.cfg.j2").render(**v), 0o640, 0, gid)
    pages = os.path.join(folder, "templates")
    ensure_dir(pages, 0o750, 0, gid)
    changed |= write_file_if_changed(os.path.join(pages, "error.html"),
                                     jinja_env.get_template("apps-auth/error.html.j2").render(**v), 0o640, 0, gid)
    env = (f"OAUTH2_PROXY_CLIENT_SECRET={secrets['apps_oidc_secret']}\n"
           f"OAUTH2_PROXY_COOKIE_SECRET={secrets['apps_cookie_secret']}\n")
    changed |= write_file_if_changed(os.path.join(folder, "secrets.env"), env, 0o600, 0, 0)
    root_ca = os.path.join(base, "stepca", "data", "certs", "root_ca.crt")
    if os.path.exists(root_ca):
        with open(root_ca) as f:
            changed |= write_file_if_changed(os.path.join(folder, "root_ca.crt"), f.read(), 0o644, 0, 0)
    return changed
