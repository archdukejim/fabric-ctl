from fabriclib.theme.check_theme import check_theme
from fabriclib.theme.constants import KEYS


def theme_css(theme, mode=""):
    """Purpose: a theme as the stylesheet that sets the 30 names app.css and the other pages draw from (manual
             1.8.6.NEW-modern-look, 1.4.2.NEW-hosted-pages): light, and dark where the device asks for it.
    Inputs:  theme — any: it is checked whole again here, since its values become CSS; mode — "light" or "dark" to show
             that one whatever the device asks (the theme page's example), "" to follow the device.
    Returns: str, the stylesheet.
    Fails:   ValidationError when the theme is not one.
    Feeds:   the console's and the site's theme stylesheets; the dev preview."""
    theme = check_theme(theme)
    light, dark = ("".join(f"--{key}:{theme[m][key]};" for key in KEYS) for m in ("light", "dark"))
    if mode:
        return f":root{{color-scheme:{mode};{dark if mode == 'dark' else light}}}\n"
    return (f":root{{color-scheme:light dark;{light}}}\n"
            f"@media (prefers-color-scheme:dark){{:root{{color-scheme:light dark;{dark}}}}}\n")
