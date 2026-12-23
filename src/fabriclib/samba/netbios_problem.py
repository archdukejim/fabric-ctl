import re

_NAME = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,14})?$")


def netbios_problem(name, hostname="", dc_name="", others=()):
    """Purpose: why a name cannot be the Domain short name (manual 1.6.3.20; AD's NetBIOS domain name, the `LAN` of
             `LAN\\jim`), if it cannot. Samba refuses some of these late and unclearly, at the provision, so setup
             and the settings' check refuse them first, each naming what it collides with (1.2.13).
    Inputs:  name — str, the name as given (case is ignored: it is kept in upper case); hostname — str, this host's
             name (its account's name in the domain is its first label, cut to 15 characters), "" to skip that
             check; dc_name — str, the domain controller's name, "" to skip; others — the short names of the
             fabrics this one is made beside (a trust needs the two to differ), each compared without case.
    Returns: str, the problem, worded for a person ("Domain short name", never "NetBIOS"); "" when it can be used.
    Fails:   never.
    Feeds:   setup/ask_netbios (asked again), setup/collect_vars (an unattended setup refused),
             deploy/check_settings' check_samba_settings (an apply refused)."""
    text = str(name or "").strip()
    low = text.lower()
    if not _NAME.match(text):
        return (f"the Domain short name {text!r}: 1 to 15 letters, digits or hyphens, starting with a letter or a "
                "digit")
    if text.isdigit():
        return f"the Domain short name {text!r}: not only digits (Windows refuses such a name)"
    if hostname and low == str(hostname).split(".")[0][:15].rstrip("-").lower():
        return (f"the Domain short name {text!r} is this host's own name ({str(hostname).split('.')[0]}): a machine "
                "and its domain cannot share one")
    if dc_name and low == str(dc_name).strip().lower():
        return (f"the Domain short name {text!r} is the domain controller's name ({dc_name}): a machine and its "
                "domain cannot share one")
    for other in others:
        if low == str(other or "").strip().lower():
            return (f"the Domain short name {text!r} is the short name of the fabric this one is made beside: a "
                    "trust needs the two to differ")
    return ""
