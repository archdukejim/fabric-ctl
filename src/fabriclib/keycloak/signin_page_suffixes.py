def signin_page_suffixes(v):
    """Purpose: the names after the `@` that fabric's sign-in page takes off a typed name (manual 1.6.3.21): the
             sign-in suffix, the extras the domain also accepts, and the AD domain, whose form Samba gives itself.
    Inputs:  v — fabric vars (ad_signin_suffix, ad_signin_suffixes_extra, ad_domain).
    Returns: list of str, lower case, each once, in that order; [] when none is set.
    Fails:   never (a setting that is not a list reads as none: check_samba_settings refuses it before this).
    Feeds:   keycloak/render_signin_theme."""
    extras = v.get("ad_signin_suffixes_extra")
    names = [v.get("ad_signin_suffix"), *(extras if isinstance(extras, list) else []), v.get("ad_domain")]
    out = []
    for name in names:
        name = str(name or "").strip().lower()
        if name and name not in out:
            out.append(name)
    return out
