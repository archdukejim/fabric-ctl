import math

from fabriclib.theme.colour_maths import contrast
from fabriclib.theme.constants import MODES, PAIRS


def contrast_checks(theme):
    """Purpose: how every measured pair of a theme reads, against WCAG 2.2 AA (manual 1.8.6.NEW-modern-look).
    Inputs:  theme — check_theme's.
    Returns: {mode: [{"colour", "on" (the two names), "what" (a person's words), "ratio" (one decimal, rounded down, so
             a failing pair never shows as passing), "least", "passes"}]}, in PAIRS' order.
    Fails:   KeyError when a colour is missing.
    Feeds:   the theme page (through the agent, or the dev preview), tests/theme."""
    out = {}
    for mode in MODES:
        colours = theme[mode]
        out[mode] = []
        for colour, ground, what, least in PAIRS:
            ratio = contrast(colours[colour], colours[ground])
            out[mode].append({"colour": colour, "on": ground, "what": what, "ratio": math.floor(ratio * 10) / 10,
                              "least": least, "passes": ratio >= least})
    return out
