from fabriclib.common.errors import ValidationError
from fabriclib.proxy.constants import (ALLOWED, ALLOWED_PREFIXES, BLOCKS, LIMIT_EXCEPT_ONLY, NEVER, NEVER_PREFIXES,
                                       NEVER_SUFFIXES)
from fabriclib.proxy.nginx_statements import nginx_statements

MAX_TEXT = 16384
# set by fabric in every location that proxies to the app (proxy/render_app_conf): at the server's level nginx would
# not pass them on to those locations, so a custom section writes them in a location of its own
SIGNED_IN = {"x-auth-request-user", "x-auth-request-email"}
LOCATION_ONLY = {"proxy_set_header", "proxy_http_version", "proxy_read_timeout", "proxy_send_timeout"}


def _never(name):
    """Purpose: why a directive is never accepted in a custom section, whatever the allow-list says (1.8.10.7).
    Inputs:  name — the directive's name, lower case.
    Returns: the reason, or "" when it is not one of them.
    Fails:   never.
    Feeds:   check_custom_section."""
    if name in NEVER:
        return NEVER[name]
    for p, why in NEVER_PREFIXES.items():
        if name.startswith(p):
            return why
    for s, why in NEVER_SUFFIXES.items():
        if name.endswith(s):
            return why
    return ""


def _check(stmts, inside):
    """Purpose: check one level of a custom section's statements, and each block's inside.
    Inputs:  stmts — nginx_statements' list; inside — the block they are in ("server", "location" or "limit_except").
    Returns: None.
    Fails:   ValidationError naming the directive and its line.
    Feeds:   check_custom_section."""
    for st in stmts:
        name, line = st["name"].lower(), st["line"]
        why = _never(name)
        if why:
            raise ValidationError(f"line {line}: `{st['name']}` is never accepted in a custom section: {why}")
        allowed = (name in ALLOWED or name.startswith(ALLOWED_PREFIXES)
                   or (inside == "limit_except" and name in LIMIT_EXCEPT_ONLY))
        if not allowed:
            raise ValidationError(f"line {line}: `{st['name']}` is not one of the directives a custom section may "
                                  "hold (manual 1.8.10.7)")
        if st["block"] is not None and name not in BLOCKS:
            raise ValidationError(f"line {line}: `{st['name']}` cannot open a block")
        if name in BLOCKS and st["block"] is None:
            raise ValidationError(f"line {line}: `{st['name']}` needs a block in braces")
        if inside == "server" and name in LOCATION_ONLY:
            raise ValidationError(f"line {line}: `{st['name']}` goes inside a `location`: fabric sets its own in each "
                                  "location, which nginx would let hide one written beside them")
        if name == "proxy_set_header" and st["args"] and st["args"][0].lower() in SIGNED_IN:
            raise ValidationError(f"line {line}: `{st['args'][0]}` is fabric's: it says who signed in")
        if name == "limit_except" and inside != "location":
            raise ValidationError(f"line {line}: `limit_except` goes inside a `location`")
        if st["block"] is not None:
            _check(st["block"], name)


def check_custom_section(text):
    """Purpose: fabric's check of an app's custom nginx section before it is rendered (manual 1.8.10.7): only the
             directives that shape the app's own traffic, never one that reads a file, loads code, changes where or
             under which name and certificate the app is served, or sends to an upstream.
    Inputs:  text — the custom section as the person wrote it (may be empty).
    Returns: the text, with its line endings made "\\n" and trailing space trimmed.
    Fails:   ValidationError naming the directive and its line: one never accepted (with why), one not on the
             allow-list, a block other than `location` and `limit_except` (inside a location), LOCATION_ONLY's
             directives outside a location, allow and deny outside `limit_except`, text nginx would read differently
             (nginx_statements), the sign-in's own headers (SIGNED_IN), or more than 16 KiB.
    Feeds:   proxy/normalize_proxied_apps."""
    text = str(text or "").replace("\r\n", "\n").rstrip()
    if len(text.encode()) > MAX_TEXT:
        raise ValidationError(f"a custom section is at most {MAX_TEXT // 1024} KiB")
    _check(nginx_statements(text), "server")
    return text
