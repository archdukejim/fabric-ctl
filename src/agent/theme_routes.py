import hashlib
import json

from agent.route_not_found import RouteNotFound
from agent.theme_cache import THEMES
from fabriclib.common.errors import ValidationError
from fabriclib.common.load_vars import load_vars
from fabriclib.common.write_audit import write_audit
from fabriclib.theme.change_theme import change_theme
from fabriclib.theme.check_theme import check_theme
from fabriclib.theme.contrast_checks import contrast_checks
from fabriclib.theme.forget_theme import forget_theme
from fabriclib.theme.new_theme import new_theme
from fabriclib.theme.palettes import PALETTES
from fabriclib.theme.publish_site_theme import publish_site_theme
from fabriclib.theme.save_kept_theme import save_kept_theme
from fabriclib.theme.symbol_svg import symbol_svg

SITE = "theme:site"                    # who may save the site's theme (1.8.6.16)
SHIPPED = "Sandstone"                  # the palette the console's own stylesheet holds


def get_themes(route, user, perms):
    """Purpose: GET /v1/themes: what the theme page shows; GET /v1/themes/shown: the theme a person's console is drawn
             in, asked for by every page (manual 1.8.6.16).
    Inputs:  route — ["themes"] or ["themes", "shown"]; user — the verified token's user, None for the host itself;
             perms — its permissions, None for the host (which may do all).
    Returns: themes: {"mine", "site", "may_site", "palettes", "checks": {"mine", "site"}, "problem": why the kept themes
             could not be read, or ""}. shown: {"version": "" for the shipped colours, else the theme's hash, "theme",
             "icon": the tab's icon as SVG}.
    Fails:   RouteNotFound for another route.
    Feeds:   agent/get_route."""
    kept = THEMES.get(user)
    site = kept["site"] or new_theme(SHIPPED)
    if route == ["themes"]:
        return {"mine": kept["mine"], "site": site, "may_site": perms is None or SITE in perms,
                "palettes": [new_theme(p) for p in PALETTES], "problem": kept["problem"],
                "checks": {"mine": contrast_checks(kept["mine"]) if kept["mine"] else None,
                           "site": contrast_checks(site)}}
    if route == ["themes", "shown"]:
        theme, shipped = kept["mine"] or site, new_theme(SHIPPED)
        colours = {m: theme[m] for m in ("light", "dark")}
        version = "" if colours == {m: shipped[m] for m in colours} else \
            hashlib.sha256(json.dumps(colours, sort_keys=True).encode()).hexdigest()[:12]
        return {"version": version, "theme": theme, "icon": symbol_svg(theme)}
    raise RouteNotFound()


def _save(actor, caller, data, perms):
    """Purpose: POST /v1/themes/save: a person's own theme, for the verified token's user and never for a name in the
             body; or the site's, for who holds theme:site, and then the pages nginx serves.
    Inputs:  actor — for the audit log; caller — the signed-in person, None for the host; data — {"for": "mine" |
             "site", "theme": a theme, or None for the site's again (a person's own only)}; perms — as get_themes'.
    Returns: {"failing": how many pairs of its colours are hard to read}.
    Fails:   ValidationError: not allowed, not a theme, the database's, or a site theme saved and not written to the
             pages (the next apply writes them).
    Feeds:   post_themes."""
    whose, theme = data.get("for"), data.get("theme")
    if whose == "site":
        if perms is not None and SITE not in perms:
            raise ValidationError("Only Directory Administrators can change the site's theme.")
        v = load_vars()
        theme = save_kept_theme("site", v["site_name"], theme, actor)
        THEMES.forget()
        write_audit(actor, "THEME_SITE", f"name={theme['name']} base={theme['base']}", source="web")
        try:
            publish_site_theme(v, theme)
        except OSError as exc:
            raise ValidationError("the site's theme is saved, but the pages fabric serves still show the old one: "
                                  f"{exc.strerror}. `sudo fabricctl --apply` writes them again") from None
    elif whose == "mine":
        if not caller:
            raise ValidationError("a theme of one's own belongs to a signed-in person")
        if theme is None:
            forget_theme(caller)
        else:
            theme = save_kept_theme("mine", caller, theme)
        THEMES.forget(caller)
        write_audit(actor, "THEME_MINE", f"name={theme['name']}" if theme else "the site's again", source="web")
    else:
        raise ValidationError("for: mine or site")
    return {"failing": sum(not c["passes"] for rows in contrast_checks(theme).values() for c in rows) if theme else 0}


def post_themes(route, actor, data, caller, perms):
    """Purpose: POST /v1/themes/draft (a change worked out, nothing kept) and /v1/themes/save (manual 1.8.6.16).
    Inputs:  route; actor, caller, perms — as _save's; data — draft: {"theme", and "palette" or "mode", "colours",
             "follow", "fix", "name"}; save: _save's.
    Returns: draft: {"theme", "checks"}; save: _save's.
    Fails:   ValidationError naming what is wrong; RouteNotFound for another route.
    Feeds:   agent/post_route."""
    if route == ["themes", "save"]:
        return _save(actor, caller, data, perms)
    if route != ["themes", "draft"]:
        raise RouteNotFound()
    if "palette" in data:
        theme = new_theme(data["palette"] if isinstance(data["palette"], str) else "")
    else:
        parts = {k: data.get(k) for k in ("colours", "follow", "fix", "name")}
        fix = parts["fix"]
        if not all(parts[k] is None or isinstance(parts[k], dict) for k in ("colours", "follow")) or not (
                fix is None or isinstance(fix, list) and all(isinstance(f, str) for f in fix)):
            raise ValidationError("colours and follow: names and values; fix: a pair of colours")
        theme = change_theme(check_theme(data.get("theme")), data.get("mode"), **parts)
    return {"theme": theme, "checks": contrast_checks(theme)}
