from fabriclib.common.errors import ValidationError
from fabriclib.theme.palettes import PALETTES, STARTS
from fabriclib.theme.rules import RULES


def new_theme(palette):
    """Purpose: a theme that is one of fabric's palettes, unchanged (manual 1.8.6.NEW-modern-look).
    Inputs:  palette — its name.
    Returns: {"name", "base" (both the palette's name), "light", "dark" ({name: "#rrggbb"}), "follow" ({follower:
             {"from": a main colour, "own": [the modes it was set apart in]}}), "set" ([modes' main colours set by hand:
             "<mode>:<name>"])}: plain data, as JSON carries it.
    Fails:   ValidationError when there is no such palette.
    Feeds:   theme/change_theme's callers, the dev preview."""
    if palette not in PALETTES:
        raise ValidationError(f"There is no palette called {str(palette)[:40]!r}. Choose one of: "
                              f"{', '.join(PALETTES)}.")
    starts = STARTS.get(palette, {})
    return {"name": palette, "base": palette, "light": dict(PALETTES[palette]["light"]),
            "dark": dict(PALETTES[palette]["dark"]), "set": [],
            "follow": {name: {"from": starts.get(name, rule[0]), "own": []} for name, rule in RULES.items()}}
