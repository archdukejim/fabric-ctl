import re

_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


def signin_suffix_problem(suffix, ad_domain, listed=(), others=None):
    """Purpose: why a name cannot be a sign-in suffix (manual 1.6.3.21: the part after the `@` of a person's long
             name, `jim@example.org`), if it cannot. The same check runs on the command, the console, the menu and
             a vars file.
    Inputs:  suffix — str, as given (case is ignored); ad_domain — str, the AD domain, whose own name is accepted
             already and so is never listed; listed — the suffixes the domain has beside this one (the suffix
             people get and the extras, without the one being checked): a name listed twice is refused;
             others — dict {name: the fabric it belongs to}: the AD domains of the fabrics this one has a trust
             with and the suffixes they claim (two domains that trust each other cannot both answer for one), or
             None.
    Returns: str, the problem, naming what it collides with; "" when the suffix can be used.
    Fails:   never.
    Feeds:   deploy/check_settings' check_samba_settings (a vars file), the sign-in suffix's units (set, add)."""
    low = str(suffix or "").strip().lower()
    labels = low.split(".")
    if len(labels) < 2 or not all(_LABEL.match(x) for x in labels):
        return (f"the sign-in suffix {suffix!r}: a DNS name of two labels or more (letters, digits, hyphens), such "
                "as example.org")
    if len(low) > 64:
        return f"the sign-in suffix {low}: at most 64 characters (it has {len(low)})"
    if low == str(ad_domain or "").strip().lower():
        return (f"the sign-in suffix {low} is the AD domain itself: every person can already sign in as "
                f"<name>@{low}, so it is not listed")
    if low in {str(x or "").strip().lower() for x in listed}:
        return f"the sign-in suffix {low} is listed already"
    for name, fabric in (others or {}).items():
        if low == str(name or "").strip().lower():
            return (f"the sign-in suffix {low} belongs to {fabric}, a fabric this one has a trust with: two domains "
                    "that trust each other cannot both answer for one suffix")
    return ""
