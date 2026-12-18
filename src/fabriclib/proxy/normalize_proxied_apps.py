import re

from fabriclib.common.errors import ValidationError
from fabriclib.proxy.app_name_refused import app_name_refused
from fabriclib.proxy.check_custom_section import check_custom_section
from fabriclib.proxy.constants import DEFAULTS, EVERYONE
from fabriclib.proxy.upstream_refused import upstream_refused

SIZE_RE = re.compile(r"^[1-9][0-9]{0,5}[km]?$")
GROUP_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$")
KEYS = {"name", "upstream", *DEFAULTS}


def _flag(app, key):
    """Purpose: an app's on/off setting as a bool.
    Inputs:  app — the entry; key — the setting.
    Returns: bool (the default when absent).
    Fails:   ValidationError for a value that is not true or false.
    Feeds:   normalize_proxied_apps."""
    raw = app.get(key, DEFAULTS[key])
    if isinstance(raw, bool):
        return raw
    if str(raw).strip().lower() in ("true", "yes", "on", "required", "1"):
        return True
    if str(raw).strip().lower() in ("false", "no", "off", "none", "0"):
        return False
    raise ValidationError(f"{key} must be on or off (got {raw!r})")


def _count(raw, key, top):
    """Purpose: a whole number setting of an app, from 1 to top.
    Inputs:  raw — the value; key — its name, for the message; top — the largest allowed.
    Returns: int.
    Fails:   ValidationError for anything else.
    Feeds:   normalize_proxied_apps."""
    text = str(raw).strip()
    if not text.isdigit() or not 1 <= int(text) <= top:
        raise ValidationError(f"{key} must be a whole number from 1 to {top} (got {raw!r})")
    return int(text)


def _one(raw, v, others, served):
    """Purpose: check one proxied app and fill its defaults (manual 1.8.10.5).
    Inputs:  raw — the entry; v — the settings; others — the names of the apps before it; served — the addresses
             fabric's pages are served on.
    Returns: the normalized entry.
    Fails:   ValidationError (without the app's name: the caller adds it).
    Feeds:   normalize_proxied_apps."""
    if not isinstance(raw, dict):
        raise ValidationError("an app is a set of settings with a name and an upstream")
    unknown = sorted(set(raw) - KEYS)
    if unknown:
        raise ValidationError(f"unknown settings {', '.join(map(str, unknown))}")
    name = str(raw.get("name") or "").strip().lower()
    why = app_name_refused(name, v, others)
    if why:
        raise ValidationError(why)
    up = raw.get("upstream")
    if not isinstance(up, dict) or not up.get("host") or up.get("port") in (None, ""):
        raise ValidationError("its upstream needs a host and a port")
    host = str(up["host"]).strip()
    why = upstream_refused(host, v, served)
    if why:
        raise ValidationError(f"upstream {why}")
    scheme = str(up.get("scheme") or DEFAULTS["scheme"]).strip().lower()
    if scheme not in ("http", "https"):
        raise ValidationError(f"upstream scheme must be http or https (got {scheme!r})")
    port = _count(up["port"], "upstream port", 65535)
    groups = raw.get("sign_in_groups") or []
    if isinstance(groups, str):
        groups = [g for g in groups.split(",")]
    groups = [str(g).strip() for g in groups if str(g).strip()]
    bad = [g for g in groups if not GROUP_RE.match(g)]
    if bad:
        raise ValidationError(f"sign-in groups {bad!r} are not group names (letters, digits, space, . _ -)")
    size = str(raw.get("max_body") or DEFAULTS["max_body"]).strip().lower()
    if not SIZE_RE.match(size):
        raise ValidationError(f"max_body must be a size such as 16m, 512k or 1048576 (got {size!r})")
    rate = raw.get("rate") or DEFAULTS["rate"]
    if not isinstance(rate, dict):
        raise ValidationError("rate needs per_second and burst")
    out = {"name": name, "upstream": {"host": host, "port": port, "scheme": scheme},
           "sign_in": _flag(raw, "sign_in"), "sign_in_groups": list(dict.fromkeys(groups)),
           "websockets": _flag(raw, "websockets"), "max_body": size,
           "rate": {"per_second": _count(rate.get("per_second", 10), "rate per second", 10000),
                    "burst": _count(rate.get("burst", 50), "rate burst", 100000)},
           "custom": check_custom_section(raw.get("custom")), "enabled": _flag(raw, "enabled")}
    if not out["sign_in"] and [g for g in out["sign_in_groups"] if g.lower() != EVERYONE.lower()]:
        raise ValidationError("sign-in groups need sign-in to be required")
    if not out["sign_in"]:
        out["sign_in_groups"] = []              # the default group alone, left from a form, means nothing without it
    elif not out["sign_in_groups"]:
        out["sign_in_groups"] = [EVERYONE]      # none set: Domain Users, every person of the directory (1.8.10.5)
    return out


def normalize_proxied_apps(v, served=()):
    """Purpose: check the setting proxied_apps and fill each app's defaults (manual 1.8.10.5, 1.8.10.10 step 1): a
             settings file with a bad app is refused before anything is rendered.
    Inputs:  v — the settings: proxied_apps (list), and what the checks read (domain, hostname, cname_*, hostname_*,
             fabric_subnet, host_ip, ip_nginx_apps); served — the addresses fabric's pages are served on.
    Returns: the list of normalized apps, in the order given; an app that signs in with no group set allows Domain
             Users. An app that signs in on an install without Keycloak is kept: it is served a placeholder until
             Keycloak is there (render_app_conf, 1.8.10.9).
    Fails:   ValidationError naming the app (its name, or its place in the list) and why: a name that is not one or
             collides (app_name_refused), an upstream refused (upstream_refused), a scheme other than http or https, a
             port, size, rate or group that is not one, sign-in groups other than Domain Users without sign-in, a custom
             section refused
             (check_custom_section), an unknown setting, or proxied_apps not a list.
    Feeds:   deploy/check_settings, proxy/add_app, proxy/change_app."""
    apps = v.get("proxied_apps") or []
    if not isinstance(apps, list):
        raise ValidationError("proxied_apps must be a list of apps")
    out = []
    for i, raw in enumerate(apps, 1):
        label = str(raw.get("name") or f"number {i}") if isinstance(raw, dict) else f"number {i}"
        try:
            out.append(_one(raw, v, [a["name"] for a in out], served))
        except ValidationError as e:
            raise ValidationError(f"proxied app {label}: {e}") from None
    return out
