from fabriclib.deploy.check_settings import check_settings
from fabriclib.dns.ad_zone.challenge_zones import challenge_zones
from fabriclib.dns.ad_zone.check_domain_keys import check_domain_keys
from fabriclib.dns.alias_grants import alias_grants
from fabriclib.dns.links.check_links import check_links
from fabriclib.dns.links.link_delegations import link_delegations
from fabriclib.dns.reverse_by_hand import reverse_by_hand
from fabriclib.dns.reverse_zones import reverse_zones
from fabriclib.federation.dns_links import dns_links
from fabriclib.ipam.load_address_plan import load_address_plan


def check_rendered(final_vars, secrets, context, federation_file):
    """Purpose: the rendered settings made whole and checked, and BIND's zone-list context set from them, the same
             for an apply and for the quick zone path (`dns add-zone` / `remove-zone`, decision 2.1.4.7, extended by
             2.1.10.21): the site's address plan (load_address_plan: the DHCP subnets and static names, manual
             1.10.4.14), the settings check (check_settings: DHCP placed and normalized, `dhcp_reverse_zones` where
             Kea registers PTRs), the linked zones beside all of it (check_links) and what each zone delegates to
             them (1.4.1.14), then the reverse zones, the PTRs set by hand that Kea's key may never replace
             (2.1.10.20), the federation links, and the names each TSIG key's `records_with_aliases` grants as the
             zone is now (2.1.4.14: the aliases follow the zone, at every render of BIND's grants); and in
             same-domain mode the refusals on the domain's keys and the zone of each challenge name (1.4.1.15.4).
    Inputs:  final_vars — render_vars' settings, changed in place (dhcp, dns, dhcp_served, dhcp_reverse_zones, ...);
             secrets — fabric's secrets (the agent's password for the plan, the federation keys); context — the
             render context, changed in place (reverse_zone_names, reverse_by_hand, federation_links, link_delegations,
             tsig_alias_grants: {key: sorted names}, challenge_zones: challenge_zones()'s list);
             federation_file — the federation registry's path.
    Returns: {"lines": list of str to show (where the plan came from, names left out), "reverse": reverse_zones(),
             "dns_digest": what DNS is rendered from out of the plan (plan_digest's "dns"), or None when DNS is not
             rendered from a plan; the caller keeps it for the plan poll once BIND took it (2.3.10.5.6)}.
    Fails:   ValidationError from load_address_plan (DHCP on and no plan to be had), check_settings,
             check_links or check_domain_keys; OSError keeping the plan read.
    Feeds:   deploy/apply_deployment, dns/publish_zone_list."""
    digest = {}
    lines = load_address_plan(final_vars, secrets, digest=digest)
    check_settings(final_vars)
    check_links(final_vars, federation_file)       # the zones another DNS server answers (1.4.1.14)
    context["link_delegations"] = link_delegations(final_vars, federation_file)
    reverse = reverse_zones(final_vars)    # reverse zones and their PTRs come from the forward A/AAAA records
    context["reverse_zone_names"] = list(reverse["zones"])
    context["reverse_by_hand"] = reverse_by_hand(reverse)      # PTRs DHCP's key may never replace (2.1.10.20)
    # federation (manual 1.9 M4): delegations, secondary zones and TSIG keys for the sites next to this one
    context["federation_links"] = dns_links(final_vars, secrets, federation_file)
    # a key's records with their aliases, worked out from the zone as it is now (2.1.4.14, manual 1.4.1.9.4)
    context["tsig_alias_grants"] = {key: sorted({n for names in covered.values() for n in names})
                                    for key, covered in alias_grants(final_vars).items()}
    # same-domain mode (1.4.1.15.4): what a key may not have on the domain, and a zone for each challenge name
    check_domain_keys(final_vars)
    context["challenge_zones"] = challenge_zones(final_vars, context["tsig_alias_grants"])
    return {"lines": lines, "reverse": reverse, "dns_digest": digest.get("dns")}
