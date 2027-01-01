"""How the 21 colours that follow a main one are made from it (manual 1.8.6.NEW-modern-look)."""
from fabriclib.theme.colour_maths import BLACK, WHITE, contrast, ensure, luminance, mix, readable


def _thread(v, c, dark, home):
    """Purpose: the symbol's thread: as light as still reads on a card.
    Inputs:  v, c, dark, home — as RULES says.
    Returns: "#rrggbb".
    Fails:   never.
    Feeds:   RULES."""
    part = 0.55 if dark else 0.5
    while not dark and part > 0.04 and contrast(mix(v, WHITE, part), c["surface"]) < 3.1:
        part -= 0.04
    return ensure(mix(v, WHITE, part), c["surface"], 3)


def _button_hover(v, c, dark, home):
    """Purpose: a button pointed at: a step from the button's own colour.
    Inputs:  v, c, dark, home — as RULES says.
    Returns: "#rrggbb".
    Fails:   never.
    Feeds:   RULES."""
    return mix(c["button"], BLACK if readable(c["button"]) == WHITE else WHITE, 0.2) if home else v


def _button_text(v, c, dark, home):
    """Purpose: what reads on a button, and on it pointed at.
    Inputs:  v, c, dark, home — as RULES says.
    Returns: "#rrggbb".
    Fails:   never.
    Feeds:   RULES."""
    return readable(c["button"]) if home else ensure(ensure(v, c["button"], 4.5), c["button-hover"], 4.5)


def _muted(v, c, dark, home):
    """Purpose: quiet text that still reads on cards and raised areas.
    Inputs:  v, c, dark, home — as RULES says.
    Returns: "#rrggbb".
    Fails:   never.
    Feeds:   RULES."""
    return ensure(ensure(mix(v, c["bg"], 0.28) if home else v, c["raised"], 4.5), c["surface"], 4.5)


def _field(v, c, dark, home):
    """Purpose: a field's edge, seen on a card.
    Inputs:  v, c, dark, home — as RULES says.
    Returns: "#rrggbb".
    Fails:   never.
    Feeds:   RULES."""
    return ensure(mix(v, c["text"], 0.45) if home else mix(v, c["bg"], 0.3), c["surface"], 3)


def _side_on(v, c, dark, home):
    """Purpose: behind the current page in the navigation.
    Inputs:  v, c, dark, home — as RULES says.
    Returns: "#rrggbb".
    Fails:   never.
    Feeds:   RULES."""
    return mix(c["side"], WHITE, 0.8) if luminance(c["side"]) > 0.3 else mix(c["side"], v, 0.22)


def _side_on_text(v, c, dark, home):
    """Purpose: the current page's text there.
    Inputs:  v, c, dark, home — as RULES says.
    Returns: "#rrggbb".
    Fails:   never.
    Feeds:   RULES."""
    return ensure(v if luminance(c["side-on"]) > 0.3 else mix(v, WHITE, 0.5), c["side-on"], 4.5)


def _soft(v, c, dark, home):
    """Purpose: the ground behind a status.
    Inputs:  v, c, dark, home — as RULES says.
    Returns: "#rrggbb".
    Fails:   never.
    Feeds:   RULES."""
    return mix(v, c["surface"], 0.85 if dark else 0.89)


# {follower: (the main colour it follows, its shade, the other colours that shade reads)}, in the order they are made.
# a shade takes (the colour followed, the theme's colours in this mode, dark?, whether it is its own main colour)
RULES = {
    "surface": ("bg", lambda v, c, dark, home: mix(v, WHITE, 0.04 if dark else 0.75) if home
                else mix(v, c["bg"], 0.92), ()),
    "raised": ("bg", lambda v, c, dark, home: mix(v, c["text"], 0.08 if dark else 0.045) if home
               else mix(v, c["bg"], 0.88), ("text",)),
    "border": ("bg", lambda v, c, dark, home: mix(v, c["text"], 0.13) if home else mix(v, c["bg"], 0.7), ("text",)),
    "field": ("bg", _field, ("text", "surface")),
    "muted": ("text", _muted, ("raised", "surface")),
    "accent-soft": ("accent1", lambda v, c, dark, home: mix(v, c["surface"], 0.82 if dark else 0.88), ("surface",)),
    "link": ("accent1", lambda v, c, dark, home: ensure(ensure(v, c["surface"], 4.5), c["accent-soft"], 4.5),
             ("surface", "accent-soft")),
    "focus": ("accent1", lambda v, c, dark, home: ensure(v, c["bg"], 3), ("bg",)),
    "button": ("accent1", lambda v, c, dark, home: v, ()),
    "button-hover": ("accent1", _button_hover, ("button",)),
    "button-text": ("accent1", _button_text, ("button", "button-hover")),
    "symbol": ("accent1", lambda v, c, dark, home: ensure(mix(v, BLACK, 0.24) if dark else v, c["surface"], 3), ()),
    "thread": ("accent1", _thread, ("surface",)),
    "side-on": ("accent1", _side_on, ("side",)),
    "side-text": ("side", lambda v, c, dark, home: ensure(mix(v, readable(v), 0.72) if home else v, c["side"], 4.5),
                  ("side",)),
    "side-on-text": ("accent1", _side_on_text, ("side-on",)),
    "good-soft": ("good", _soft, ("surface",)),
    "warn-soft": ("warn", _soft, ("surface",)),
    "bad-soft": ("bad", _soft, ("surface",)),
    "queries": ("accent1", lambda v, c, dark, home: ensure(v if dark else mix(v, WHITE, 0.14), c["surface"], 3),
                ("surface",)),
    "blocked": ("bad", lambda v, c, dark, home: ensure(v if dark else mix(v, WHITE, 0.1), c["surface"], 3),
                ("surface",)),
}


def paint(colours, name, source, mode):
    """Purpose: a follower's colour, made from the main colour it follows.
    Inputs:  colours — one mode's {name: "#rrggbb"}; name — a key of RULES; source — the main colour followed; mode —
             "light" or "dark".
    Returns: "#rrggbb".
    Fails:   KeyError when `name` is no follower.
    Feeds:   theme/change_theme."""
    home, shade, _ = RULES[name]
    return shade(colours[source], colours, mode == "dark", source == home)
