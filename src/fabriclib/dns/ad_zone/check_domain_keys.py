from fabriclib.common.errors import ValidationError
from fabriclib.dns.ad_zone.challenge_zones import PREFIX
from fabriclib.samba.same_domain import same_domain

WHY = ("in same-domain mode the domain's zone is the directory's and takes no TSIG-signed update (manual "
       "1.4.1.15.4)")
RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "TXT", "SRV")


def check_domain_keys(v):
    """Purpose: in same-domain mode, what a TSIG key or an ACL may not be given on the domain itself, and the one
             label a record of the domain may not carry (manual 1.4.1.15.4). A key that names the records it
             proves is fine: each gets a zone for its challenge name (challenge_zones). A key or ACL for any name
             of the domain, or for every challenge name of it, would need AD's zone to take its updates, which it
             never does; and a record under `_acme-challenge` would sit where a challenge zone answers.
    Inputs:  v — rendered settings: domain, ad_domain, tsig_keys (normalized), bind_acl_policies, dns (the domain's
             records under dynamic_zone_var).
    Returns: None; nothing is checked in apart mode.
    Fails:   ValidationError naming the key, ACL or record, why, and what to do instead.
    Feeds:   deploy/check_rendered (an apply and the quick zone path, before anything is written)."""
    if not same_domain(v):
        return
    domain = str(v["domain"]).lower().rstrip(".")
    instead = (f"Name the records it proves instead (each gets a zone for its challenge name), or give it a zone "
               f"other than {domain}")
    for key in v.get("tsig_keys") or []:
        if str(key.get("domain") or domain).lower() != domain:
            continue
        if key.get("records") or key.get("records_with_aliases"):
            continue
        if key.get("any_name"):
            raise ValidationError(f"TSIG key {key['name']} may change any name of {domain}: {WHY}. {instead}")
        if key.get("primary"):
            raise ValidationError(f"TSIG key {key['name']} may change every challenge name of {domain}: {WHY}. "
                                  f"{instead}")
    for acl, policy in (v.get("bind_acl_policies") or {}).items():
        if str(policy.get("domain") or "").lower() == domain and policy.get("any_name") and not policy.get("records"):
            raise ValidationError(f"ACL {acl} lets its keys change any name of {domain}: {WHY}. {instead}")
    zone = ((v.get("dns") or {}).get("dynamic_zone_var") or {}) if isinstance(v.get("dns"), dict) else {}
    for rtype in RECORD_TYPES:
        for rec in zone.get(rtype) or []:
            name = str((rec or {}).get("name") or "").lower().rstrip(".")
            if PREFIX in name.split("."):
                raise ValidationError(f"{rtype} record {name} of {domain}: a name under {PREFIX} is a certificate's "
                                      "challenge name, which in same-domain mode is answered by a zone of its own "
                                      "that only its key writes (manual 1.4.1.15.4). Remove the record; to prove "
                                      "the name by DNS, give a TSIG key that record")
