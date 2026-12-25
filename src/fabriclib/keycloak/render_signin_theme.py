import hashlib
import os

from fabriclib.common.errors import ValidationError
from fabriclib.keycloak.signin_page_suffixes import signin_page_suffixes

THEME = "fabric"                                  # the realm's login theme (ensure_realm), and its folder's name
FILES = (("keycloak/theme/long-name.js.j2", "login/resources/js/long-name.js"),
         ("keycloak/theme/theme.properties.j2", "login/theme.properties"))


def render_signin_theme(jinja_env, out, final_vars):
    """Purpose: render fabric's sign-in page (manual 1.6.3.21) into the render folder: Keycloak's own page with one
             script, which sends a long name as the short one. The script is rendered first, with the suffixes,
             and the theme's properties name it with its content's hash, so a changed list is a changed address.
    Inputs:  jinja_env; out — the render folder; final_vars — rendered settings (signin_page_suffixes' inputs).
    Returns: str, the script's version (the first 12 hex digits of its SHA-256).
    Fails:   ValidationError naming the template when one does not render; OSError writing.
    Feeds:   deploy/render_templates (installed by deploy/install_keycloak_theme)."""
    values = {"signin_suffixes": signin_page_suffixes(final_vars), "script_version": ""}
    for src, dest in FILES:
        try:
            text = jinja_env.get_template(src).render(**values)
        except Exception as e:                  # any template error: say which template
            raise ValidationError(f"rendering {src}: {e}")
        path = os.path.join(out, "keycloak", "themes", THEME, dest)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)
        if not values["script_version"]:
            values["script_version"] = hashlib.sha256(text.encode()).hexdigest()[:12]
    return values["script_version"]
