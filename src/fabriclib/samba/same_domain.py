def same_domain(v):
    """Purpose: whether this install is in same-domain mode (manual 1.6.3.19): the AD domain is fabric's own domain,
             so the domain's DNS zone is AD's and fabric's records are published into it (1.4.1.15). The mode is no
             setting of its own: it follows from the two names, so nothing can disagree.
    Inputs:  v — settings: domain, ad_domain.
    Returns: bool; False while either name is missing.
    Fails:   never.
    Feeds:   deploy/check_samba_settings, deploy/render_templates, dns/ad_zone/publish_ad_zone and every caller
             that treats the domain's zone apart."""
    domain, ad = str(v.get("domain") or "").lower().rstrip("."), str(v.get("ad_domain") or "").lower().rstrip(".")
    return bool(domain) and domain == ad
