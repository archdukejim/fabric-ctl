"""Sums on colours (manual 1.8.6.NEW-modern-look), every colour "#rrggbb": contrast as WCAG 2.2 defines it, and the
mixes and corrections the theme's rules are made of."""
import math

WHITE, BLACK, INK = "#ffffff", "#000000", "#111111"


def _rgb(colour):
    """Purpose: a colour's three parts.
    Inputs:  colour — "#rrggbb".
    Returns: [red, green, blue], each 0 to 255.
    Fails:   ValueError when it is no such colour.
    Feeds:   this file."""
    return [int(colour[i:i + 2], 16) for i in (1, 3, 5)]


def _hex(parts):
    """Purpose: a colour from its parts, rounded half up.
    Inputs:  parts — three numbers, 0 to 255.
    Returns: "#rrggbb".
    Fails:   never.
    Feeds:   mix, shade."""
    return "#" + "".join(f"{math.floor(v + 0.5):02x}" for v in parts)


def luminance(colour):
    """Purpose: how light a colour is, as WCAG 2.2 defines relative luminance.
    Inputs:  colour — "#rrggbb".
    Returns: float, 0 (black) to 1 (white).
    Fails:   ValueError when it is no such colour.
    Feeds:   contrast, theme/rules."""
    parts = [v / 255 for v in _rgb(colour)]
    red, green, blue = (v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4 for v in parts)
    return 0.2126 * red + 0.7152 * green + 0.0722 * blue


def contrast(one, other):
    """Purpose: the contrast between two colours.
    Inputs:  one, other — "#rrggbb", in either order.
    Returns: float, 1 (the same) to 21.
    Fails:   ValueError when either is no such colour.
    Feeds:   readable, ensure, theme/rules, theme/contrast_checks."""
    a, b = luminance(one), luminance(other)
    return (max(a, b) + 0.05) / (min(a, b) + 0.05)


def mix(one, other, part):
    """Purpose: a colour between two.
    Inputs:  one, other — "#rrggbb"; part — 0 (all `one`) to 1 (all `other`).
    Returns: "#rrggbb".
    Fails:   ValueError when either is no such colour.
    Feeds:   ensure, theme/rules."""
    return _hex(a + (b - a) * part for a, b in zip(_rgb(one), _rgb(other)))


def readable(ground):
    """Purpose: the text colour for a ground: white where it reads, else near-black, else black.
    Inputs:  ground — "#rrggbb".
    Returns: "#rrggbb".
    Fails:   ValueError when it is no such colour.
    Feeds:   theme/rules."""
    if contrast(WHITE, ground) >= 4.5 or contrast(WHITE, ground) >= contrast(BLACK, ground):
        return WHITE
    return INK if contrast(INK, ground) >= 4.5 else BLACK


def ensure(colour, ground, least):
    """Purpose: a colour that reads on a ground, moved no further toward black or white than it must be.
    Inputs:  colour, ground — "#rrggbb"; least — the contrast wanted.
    Returns: "#rrggbb": `colour` itself when it reads already.
    Fails:   ValueError when either is no such colour.
    Feeds:   other_mode, theme/rules, theme/change_theme."""
    if contrast(colour, ground) >= least:
        return colour
    end = WHITE if contrast(WHITE, ground) > contrast(BLACK, ground) else BLACK
    part = 0.03
    while part < 1:
        tried = mix(colour, end, part)
        if contrast(tried, ground) >= least:
            return tried
        part += 0.03
    return end


def _shade(colour, light):
    """Purpose: a colour's hue at another lightness, its saturation at most 80 %.
    Inputs:  colour — "#rrggbb"; light — 0 to 1 (HSL).
    Returns: "#rrggbb".
    Fails:   ValueError when it is no such colour.
    Feeds:   other_mode."""
    red, green, blue = (v / 255 for v in _rgb(colour))
    high, low = max(red, green, blue), min(red, green, blue)
    spread, middle = high - low, (high + low) / 2
    saturation = spread / (1 - abs(2 * middle - 1)) if spread else 0
    if not spread:
        hue = 0
    elif high == red:
        hue = ((green - blue) / spread + 6) % 6
    elif high == green:
        hue = (blue - red) / spread + 2
    else:
        hue = (red - green) / spread + 4
    reach = min(saturation, 0.8) * min(light, 1 - light)
    steps = ((k + hue * 2) % 12 for k in (0, 8, 4))
    return _hex(255 * (light - reach * max(-1, min(q - 3, 9 - q, 1))) for q in steps)


def other_mode(colour, surface, mode):
    """Purpose: the same main colour, shaded to read in the other mode.
    Inputs:  colour — "#rrggbb"; surface — the cards' colour in that mode; mode — the mode it is for.
    Returns: "#rrggbb".
    Fails:   ValueError when either is no such colour.
    Feeds:   theme/change_theme."""
    for step in range(51):
        tried = _shade(colour, 0.45 + step * 0.011 if mode == "dark" else 0.55 - step * 0.011)
        if contrast(tried, surface) >= 5.6:
            return tried
    return ensure(colour, surface, 5.6)
