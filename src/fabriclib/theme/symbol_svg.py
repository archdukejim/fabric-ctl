from fabriclib.theme.check_theme import check_theme


def symbol_svg(theme):
    """Purpose: the browser tab's icon, fabric's symbol, in a theme's two symbol colours (manual 2.1.8.73, 1.8.6.16):
             the drawing static/setup-site/favicon.svg ships in Sandstone's.
    Inputs:  theme — any: checked whole here, since its values go into a file browsers read.
    Returns: str, SVG.
    Fails:   ValidationError when the theme is not one.
    Feeds:   theme/site_theme_files, agent/theme_routes."""
    theme = check_theme(theme)
    light, dark = (f".f{{fill:{theme[m]['symbol']}}}.t{{fill:{theme[m]['thread']}}}" for m in ("light", "dark"))
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" shape-rendering="crispEdges">'
            f"<title>fabric-ctl</title><style>{light}@media (prefers-color-scheme:dark){{{dark}}}</style>"
            '<path class="f" d="M7 0H13V3H8V15H5V2H6V1H7Z"/><path class="t" d="M1 6H4V9H1ZM9 6H14V9H9Z"/></svg>\n')
