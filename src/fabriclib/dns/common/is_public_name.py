from fabriclib.dns.constants import PRIVATE_TLDS


def is_public_name(name):
    """Purpose: whether a zone name sits under a public top-level domain (manual 1.4.1.3).
    Inputs:  name — a checked zone name.
    Returns: False under home.arpa or a private-use top-level domain (PRIVATE_TLDS), True otherwise.
    Fails:   never.
    Feeds:   dns/add_zone, dns/links/link_refused, menu/edit_dns, menu/edit_zone_links."""
    return not (name == "home.arpa" or name.endswith(".home.arpa") or name.rsplit(".", 1)[-1] in PRIVATE_TLDS)
