import re

from fabriclib.common.errors import ValidationError
from fabriclib.theme.constants import KEYS, MAINS, MODES, NAME_MAX
from fabriclib.theme.palettes import PALETTES
from fabriclib.theme.rules import RULES

COLOUR_RE = re.compile(r"#[0-9a-f]{6}")
FIELDS = {"name", "base", "light", "dark", "follow", "set"}


def check_colour(value, what):
    """Purpose: one colour a person typed or a browser's colour field sent. A theme's values are written into a
             stylesheet, so nothing but a colour may pass.
    Inputs:  value — any; what — how to name it in a refusal.
    Returns: "#rrggbb", in lower case.
    Fails:   ValidationError when it is not # and six hex digits.
    Feeds:   check_theme, theme/change_theme."""
    text = value.strip().lower() if isinstance(value, str) else ""
    if not COLOUR_RE.fullmatch(text):
        raise ValidationError(f"{what}: {str(value)[:40]!r} is not a colour. Write # and six digits or letters a to f, "
                              "such as #0b625c.")
    return text


def check_theme(theme):
    """Purpose: a whole theme before it is kept or written into a stylesheet (manual 1.8.6.NEW-modern-look): every part
             there, nothing beside it, each colour a colour.
    Inputs:  theme — any, as new_theme gives it.
    Returns: the theme, its name trimmed, as new plain data.
    Fails:   ValidationError saying which part is wrong.
    Feeds:   theme/change_theme, theme/theme_css."""
    if not isinstance(theme, dict) or set(theme) != FIELDS:
        raise ValidationError("This is not a whole theme.")
    name = theme["name"].strip() if isinstance(theme["name"], str) else ""
    if not name or len(name) > NAME_MAX or not name.isprintable():
        raise ValidationError(f"Give the theme a name of 1 to {NAME_MAX} characters.")
    if not isinstance(theme["base"], str) or theme["base"] not in PALETTES:
        raise ValidationError("The theme starts from no palette fabric has.")
    out = {"name": name, "base": theme["base"]}
    for mode in MODES:
        colours = theme[mode]
        if not isinstance(colours, dict) or set(colours) != set(KEYS):
            raise ValidationError(f"The theme's {mode} colours are not the {len(KEYS)} a theme has.")
        out[mode] = {key: check_colour(colours[key], f"{mode}, {key}") for key in KEYS}
    follow = theme["follow"]
    if not isinstance(follow, dict) or set(follow) != set(RULES) or not all(
            isinstance(f, dict) and set(f) == {"from", "own"} and f["from"] in MAINS and isinstance(f["own"], list)
            and all(m in MODES for m in f["own"]) for f in follow.values()):
        raise ValidationError("The theme does not say which main colour each of the others follows.")
    out["follow"] = {name: {"from": follow[name]["from"], "own": [m for m in MODES if m in follow[name]["own"]]}
                     for name in RULES}
    known = {f"{mode}:{key}" for mode in MODES for key in MAINS}
    if not isinstance(theme["set"], list) or not all(isinstance(s, str) and s in known for s in theme["set"]):
        raise ValidationError("The theme names a main colour that does not exist.")
    out["set"] = sorted(set(theme["set"]))
    return out
