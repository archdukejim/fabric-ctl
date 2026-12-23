from fabriclib.samba.signin_suffix_problem import signin_suffix_problem


def suggested_signin_suffix(domain, ad_domain):
    """Purpose: the sign-in suffix setup suggests (manual 1.6.3.21): the organisation's own name, which is fabric's
             domain without its first label (`home.example.org` suggests `example.org`); a domain of two labels
             suggests itself.
    Inputs:  domain — str, fabric's DNS domain; ad_domain — str, the AD domain, which is never a suffix.
    Returns: str, the suggestion in lower case; "" when there is none to offer: no domain yet, or the name is one
             the domain cannot take (signin_suffix_problem: the AD domain itself), so setup asks with no default.
    Fails:   never.
    Feeds:   setup/ask_signin_suffix, setup/advanced/menu_items (the value shown)."""
    labels = str(domain or "").strip().lower().split(".")
    name = ".".join(labels[1:] if len(labels) > 2 else labels)
    return "" if not name or signin_suffix_problem(name, ad_domain) else name
