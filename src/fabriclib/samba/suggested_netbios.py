from fabriclib.samba.netbios_problem import netbios_problem


def suggested_netbios(ad_domain, hostname="", dc_name="", others=()):
    """Purpose: the Domain short name setup suggests (manual 1.6.3.20): the AD domain's first label in upper case, cut
             to 15 characters; what every install before 0.11.0 was given without being asked.
    Inputs:  ad_domain — str, the AD domain; hostname, dc_name, others — as netbios_problem takes them.
    Returns: str, the suggestion; "" when there is none to offer: no AD domain yet, or the first label is a name the
             domain cannot have (the host is named `lan` in `lan.example.org`), so setup asks with no default.
    Fails:   never.
    Feeds:   setup/ask_netbios, setup/collect_vars (unattended), setup/advanced/menu_items (the value shown)."""
    name = str(ad_domain or "").split(".")[0][:15].rstrip("-").upper()
    return "" if not name or netbios_problem(name, hostname, dc_name, others) else name
