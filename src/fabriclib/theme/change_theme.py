from fabriclib.common.errors import ValidationError
from fabriclib.theme.check_theme import check_colour, check_theme
from fabriclib.theme.colour_maths import ensure, other_mode
from fabriclib.theme.constants import BOTH_MODES, KEYS, MAINS, MODES, PAIRS
from fabriclib.theme.rules import RULES, paint


def _spread(theme, mode, changed):
    """Purpose: repaint what follows the changed colours, then what is made with a repainted one. A colour set apart in
             this mode stays.
    Inputs:  theme — changed in place; mode; changed — the names of the colours that changed.
    Returns: None.
    Fails:   never.
    Feeds:   _set_colour, _set_follow."""
    colours, changed = theme[mode], set(changed)
    for name, (_, _, reads) in RULES.items():
        follow = theme["follow"][name]
        if name in changed or mode in follow["own"]:
            continue
        if follow["from"] in changed or changed.intersection(reads):
            made = paint(colours, name, follow["from"], mode)
            if made != colours[name]:
                colours[name] = made
                changed.add(name)


def _set_colour(theme, mode, name, value):
    """Purpose: one colour set by hand. A follower is set apart in this mode; an accent or a status colour takes a
             matching shade in the other mode, unless it was set by hand there.
    Inputs:  theme — changed in place; mode; name — of KEYS; value — a checked colour.
    Returns: None.
    Fails:   never.
    Feeds:   change_theme."""
    theme[mode][name] = value
    if name in RULES:
        own = theme["follow"][name]["own"]
        theme["follow"][name]["own"] = [m for m in MODES if m == mode or m in own]
    else:
        theme["set"] = sorted({*theme["set"], f"{mode}:{name}"})
    _spread(theme, mode, [name])
    other = "dark" if mode == "light" else "light"
    if name in BOTH_MODES and f"{other}:{name}" not in theme["set"]:
        theme[other][name] = other_mode(value, theme[other]["surface"], other)
        _spread(theme, other, [name])


def _set_follow(theme, name, source):
    """Purpose: make a colour follow a main one again, in both modes.
    Inputs:  theme — changed in place; name — of RULES; source — of MAINS.
    Returns: None.
    Fails:   never.
    Feeds:   change_theme."""
    theme["follow"][name] = {"from": source, "own": []}
    for mode in MODES:
        theme[mode][name] = paint(theme[mode], name, source, mode)
        _spread(theme, mode, [name])


def change_theme(theme, mode, colours=None, follow=None, fix=None, name=None):
    """Purpose: a theme with a person's changes, everything that follows them repainted (manual 1.8.6.NEW-modern-look).
             The main colours go first, then what follows which, then the single colours, so one form can change them
             together and a colour set by hand is never painted over by its own form.
    Inputs:  theme — new_theme's or an earlier change's; mode — the mode the colours are for; colours — {name: value},
             only those that differ from the theme's are changes; follow — {follower: main colour, or "own" to set
             it apart in this mode}, only those that differ from what this mode has are changes; fix — a pair to make
             readable, (colour, ground) of PAIRS; name — the theme's new name. A changed palette without one is
             called "My <palette>".
    Returns: the new theme; the one given is left as it was.
    Fails:   ValidationError naming what is wrong; nothing is changed.
    Feeds:   the theme page (through the agent, or the dev preview), tests/theme."""
    before = check_theme(theme)
    after = check_theme(theme)
    if mode not in MODES:
        raise ValidationError("Choose light or dark.")
    wanted = {}
    for key, value in (colours or {}).items():
        if key not in KEYS:
            raise ValidationError(f"A theme has no colour called {str(key)[:40]!r}.")
        value = check_colour(value, key)
        if value != before[mode][key]:
            wanted[key] = value
    for key, source in (follow or {}).items():
        if key not in RULES or source not in (*MAINS, "own"):
            raise ValidationError(f"{str(key)[:40]!r} cannot follow {str(source)[:40]!r}.")
    for key in (k for k in KEYS if k in MAINS and k in wanted):
        _set_colour(after, mode, key, wanted[key])
    for key in (k for k in RULES if k in (follow or {})):
        was = before["follow"][key]
        if follow[key] == ("own" if mode in was["own"] else was["from"]):
            continue
        if follow[key] == "own":
            after["follow"][key]["own"] = [m for m in MODES if m == mode or m in was["own"]]
        else:
            _set_follow(after, key, follow[key])
    for key in (k for k in KEYS if k in RULES and k in wanted):
        _set_colour(after, mode, key, wanted[key])
    if fix is not None:
        least = {(p[0], p[1]): p[3] for p in PAIRS}.get(tuple(fix))
        if least is None:
            raise ValidationError("There is no such pair of colours to fix.")
        now = after[mode]
        value = ensure(now[fix[0]], now[fix[1]], least)
        if value != now[fix[0]]:
            _set_colour(after, mode, fix[0], value)
    if name is not None and name != before["name"]:
        after["name"] = name
    elif after != before and after["name"] == after["base"]:
        after["name"] = f"My {after['base'].lower()}"
    return check_theme(after)
