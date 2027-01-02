import json
import os

from fabriclib.common.errors import ValidationError
from fabriclib.theme.check_theme import check_theme
from fabriclib.theme.symbol_svg import symbol_svg
from fabriclib.theme.theme_css import theme_css

COPY = "site-theme.json"             # in fabric's config folder: the site theme as last published


def read_site_theme_copy(config_dir):
    """Purpose: the site theme as last published, from its copy on the host: what an apply renders, and what is shown
             while Postgres does not answer (manual 1.9.8.16).
    Inputs:  config_dir — fabric's config folder.
    Returns: the theme, or None when none was published or the copy is not a theme (a hand edit).
    Fails:   never.
    Feeds:   deploy/render_templates, theme/publish_site_theme, agent/theme_cache."""
    try:
        with open(os.path.join(config_dir, COPY), encoding="utf-8") as f:
            return check_theme(json.load(f))
    except (OSError, ValueError, ValidationError):
        return None


def site_theme_files(theme):
    """Purpose: what every page fabric's nginx serves, and the sign-in page, read from /shared/ (manual 1.4.2.8), in a
             theme.
    Inputs:  theme — the site's.
    Returns: {file name: text}: the stylesheet and the tab's icon.
    Fails:   ValidationError when the theme is not one.
    Feeds:   deploy/render_templates, theme/publish_site_theme."""
    return {"theme.css": theme_css(theme), "favicon.svg": symbol_svg(theme)}
