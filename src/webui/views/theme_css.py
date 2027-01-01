import re

NAME_RE = re.compile(r"[a-z][a-z0-9-]{0,29}")
COLOUR_RE = re.compile(r"#[0-9a-f]{6}")


def _block(colours, scheme, where=":root"):
    """Purpose: one rule that sets a mode's colours.
    Inputs:  colours — {name: "#rrggbb"}; scheme — CSS color-scheme; where — the rule's selector.
    Returns: CSS str.
    Fails:   ValueError when a name or a value is not one.
    Feeds:   theme_css."""
    for name, value in colours.items():
        if not NAME_RE.fullmatch(name) or not COLOUR_RE.fullmatch(str(value)):
            raise ValueError("a theme holds something that is not a colour")
    return f"{where}{{color-scheme:{scheme};" + "".join(f"--{k}:{v};" for k, v in colours.items()) + "}\n"


def theme_css(theme, mode="", safe=None):
    """Purpose: A theme as the stylesheet loaded after app.css (manual 1.8.6.NEW-modern-look): the strict
             Content-Security-Policy allows no inline style. Each name and value is checked again here, whatever the
             agent checked: nothing but a colour may reach a stylesheet.
    Inputs:  theme — {"light", "dark": {name: "#rrggbb"}}; mode — "light" or "dark" to show that one whatever the device
             asks (the Theme page's Show), "" to follow the device; safe — a palette for the parts marked `safe`,
             so the buttons that undo an unreadable choice stay readable; None: no such parts.
    Returns: CSS str.
    Fails:   ValueError when a name or a value is not one; KeyError when a mode is missing.
    Feeds:   src/webui/routes/theme_page."""
    if mode in ("light", "dark"):
        return _block(theme[mode], mode) + (_block(safe[mode], mode, ".safe") if safe else "")
    return (_block(theme["light"], "light dark") + "@media (prefers-color-scheme:dark){\n"
            + _block(theme["dark"], "light dark") + "}\n")
