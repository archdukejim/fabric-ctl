import hashlib
import os

from fabriclib.common.errors import ValidationError
from fabriclib.keycloak.signin_page_suffixes import signin_page_suffixes
from fabriclib.setup.site.read_site_files import read_site_files

THEME = "fabric"                                  # the realm's login theme (ensure_realm), and its folder's name
# the colours fabric ships, for when the web server's own file does not answer (manual 1.4.2.NEW-hosted-pages)
COLOURS = "theme.css"
# in order: each file names the versions of those before it
FILES = (("keycloak/theme/long-name.js.j2", "login/resources/js/long-name.js", "script_version"),
         ("keycloak/theme/signin.css.j2", "login/resources/css/signin.css", "look_version"),
         ("keycloak/theme/theme.properties.j2", "login/theme.properties", ""))


def render_signin_theme(jinja_env, out, final_vars):
    """Purpose: render fabric's sign-in page (manual 1.6.3.21, 1.4.2.NEW-hosted-pages) into the render folder:
             Keycloak's own page with fabric's look and one script, which sends a long name as the short one. The
             theme's properties name each file with its content's hash, so a changed file is a changed address.
    Inputs:  jinja_env; out — the render folder; final_vars — rendered settings (signin_page_suffixes' inputs).
    Returns: str, the script's version (the first 12 hex digits of its SHA-256).
    Fails:   ValidationError naming the template when one does not render; OSError reading the site's files or writing.
    Feeds:   deploy/render_templates (installed by deploy/install_keycloak_theme)."""
    colours = read_site_files()[COLOURS]
    values = {"signin_suffixes": signin_page_suffixes(final_vars), "theme_version": _version(colours)}
    _write(out, f"login/resources/css/{COLOURS}", colours)
    for src, dest, version in FILES:
        try:
            text = jinja_env.get_template(src).render(**values)
        except Exception as e:                  # any template error: say which template
            raise ValidationError(f"rendering {src}: {e}")
        _write(out, dest, text)
        if version:
            values[version] = _version(text)
    return values["script_version"]


def _version(text):
    """Purpose: a file's version for its address, from its content.
    Inputs:  text — the file.
    Returns: str, the first 12 hex digits of its SHA-256.
    Fails:   never.
    Feeds:   render_signin_theme."""
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def _write(out, dest, text):
    """Purpose: write one file of the theme into the render folder.
    Inputs:  out — the render folder; dest — the path inside the theme; text — the file.
    Returns: None.
    Fails:   OSError writing.
    Feeds:   render_signin_theme."""
    path = os.path.join(out, "keycloak", "themes", THEME, dest)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
