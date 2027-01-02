import hashlib
import json

from webui.devpreview.fabric_rules import (FABRIC_PERMISSIONS, PALETTES, change_theme, check_theme, contrast_checks,
                                           new_theme, symbol_svg)


def fake_themes(state, who, method, route, body):
    """Purpose: The fake agent's themes (manual 1.8.6.16), by fabriclib's own rules, kept in memory.
    Inputs:  state — DevState (data["themes"]: {"mine", "site"}); who — {"user", "perms"}: every permission stands for a
             Directory Administrator; method; route — segments after /v1/; body — dict.
    Returns: (status, answer) for /v1/themes, /v1/themes/shown, /v1/themes/draft and /v1/themes/save; None for
             another route, or without fabriclib.
    Fails:   ValidationError as fabriclib.theme's.
    Feeds:   fake_agent."""
    if route[:1] != ["themes"] or new_theme is None:
        return None
    kept = state.data.setdefault("themes", {"mine": None, "site": new_theme("Sandstone")})
    admin = set(who["perms"]) >= set(FABRIC_PERMISSIONS)
    if method == "GET" and route == ["themes"]:
        return 200, {**kept, "may_site": admin, "palettes": [new_theme(p) for p in PALETTES],
                     "checks": {k: contrast_checks(t) if t else None for k, t in kept.items()}}
    if method == "GET" and route == ["themes", "shown"]:
        theme, shipped = kept["mine"] or kept["site"], new_theme("Sandstone")
        same = all(theme[m] == shipped[m] for m in ("light", "dark"))
        version = "" if same else hashlib.sha256(json.dumps(theme, sort_keys=True).encode()).hexdigest()[:12]
        return 200, {"version": version, "theme": theme, "icon": symbol_svg(theme)}
    if method == "POST" and route == ["themes", "draft"]:
        if "palette" in body:
            theme = new_theme(body["palette"])
        else:
            theme = change_theme(body.get("theme"), body.get("mode"), body.get("colours"), body.get("follow"),
                                 body.get("fix"), body.get("name"))
        return 200, {"theme": theme, "checks": contrast_checks(theme)}
    if method == "POST" and route == ["themes", "save"]:
        whose = "site" if body.get("for") == "site" else "mine"
        if whose == "site" and not admin:
            return 403, {"error": "Only Directory Administrators can change the site's theme."}
        theme = None if whose == "mine" and body.get("theme") is None else check_theme(body.get("theme"))
        kept[whose] = theme
        state.log("THEME_SAVE", f"{whose} (in memory)")
        return 200, {"failing": sum(not c["passes"] for rows in contrast_checks(theme).values() for c in rows)
                     if theme else 0}
    return None
