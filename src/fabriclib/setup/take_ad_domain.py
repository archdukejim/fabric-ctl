from fabriclib.common.console import NC, YELLOW
from fabriclib.samba.dc_provisioned import dc_provisioned

# said before the domain is taken (manual 1.6.3.19): what same-domain mode means, and that it is for good
WARNING = ("fabric's DNS records of {domain} are kept in the directory. A TSIG key cannot write names of the domain "
           "itself; each certificate by DNS gets a small zone for its challenge name. This is permanent, as the "
           "domain's name is.")
# home.arpa works and is nobody's own: two fabrics left on it cannot later trust each other (2.1.6.126)
SHARED = ("{domain} is every home network's name: it works, and two fabrics that both keep it cannot later trust "
          "each other. A domain name of your own avoids that.")


def take_ad_domain(ctx):
    """Purpose: a new install's AD domain (manual 1.6.3.19, decision 2.1.6.126): it is the install's own domain
             name, so nothing is asked. Setup offers no separate AD domain; a vars file that names one keeps it
             (an install in apart mode). What the domain's name may be is the domain question's own check
             (valid_setting: two labels or more, never .local), which is all an AD domain needs of it.
             An AD domain setup itself took (ctx.ad_domain_taken: in this run, or the saved settings had the two
             names alike when this run read them) follows the domain's name while the domain controller does not
             exist yet: a setup run again with another domain name must not leave the first name behind as a
             separate AD domain. Nothing of this is a setting (2.1.6.127).
    Inputs:  ctx — SetupContext; reads ctx.vars domain and ad_domain, ctx.ad_domain_taken and ctx.deploy_base
             (whether the domain exists); sets ad_domain and ctx.ad_domain_taken.
    Returns: None; two lines printed when the domain is taken: what same-domain mode means, and, for home.arpa,
             that the name is shared.
    Fails:   never.
    Feeds:   setup/collect_vars, setup/advanced/setup_menu."""
    domain = str(ctx.vars.get("domain") or "").lower()
    ad = str(ctx.vars.get("ad_domain") or "").lower()
    if ad == domain and ad:
        ctx.ad_domain_taken = domain
        return
    taken = str(getattr(ctx, "ad_domain_taken", None) or "").lower()
    if ad and (ad != taken or dc_provisioned(getattr(ctx, "deploy_base", ""))):
        return                                 # a vars file's own AD domain, or a domain that exists: kept
    ctx.vars["ad_domain"] = domain
    ctx.ad_domain_taken = domain
    print(f"    Windows (AD) domain: {domain}, the same name. {WARNING.format(domain=domain)}")
    if domain == "home.arpa" or domain.endswith(".home.arpa"):
        print(f"    {YELLOW}{SHARED.format(domain=domain)}{NC}")
