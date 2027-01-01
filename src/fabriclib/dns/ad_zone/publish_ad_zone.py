from fabriclib.dns.ad_zone.errors import NotAllPublished
from fabriclib.dns.ad_zone.wanted_records import wanted_records
from fabriclib.dns.ad_zone.zone_request import zone_request
from fabriclib.dns.links.link_delegations import link_delegations
from fabriclib.dns_filter.flush_published_names import flush_published_names
from fabriclib.samba.same_domain import same_domain


def publish_ad_zone(v, context=None, container="samba", request=zone_request, flush=flush_published_names):
    """Purpose: in same-domain mode, the last step of publishing the domain's own zone (manual 1.4.1.15.1): fabric's
             records, as the settings hold them, written into AD's zone by the publisher in the DC, where apart mode
             swaps a zone file in. Then the filtering resolver forgets each name that changed (2.1.4.9). In apart
             mode nothing is done and nothing is asked of the DC.
    Inputs:  v — rendered settings (domain, ad_domain, dns, host_ip, dhcp, install_kea, install_resolver);
             context — the render's context (link_delegations; None: the linked zones are read here, as a
             render reads them); container — the DC's; request, flush — the calls to the DC and the resolver
             (tests give their own).
    Returns: None in apart mode; else {"added", "changed", "removed": names, "same": int, "flushed": int,
             "flush_error": str or None}.
    Fails:   ValidationError when the DC is not running or refuses a record (nothing written); NotAllPublished
             (a ValidationError), once the rest is published, when a record's name is one a joined machine or AD
             already holds: "not published: ..." naming each and whose it is (1.4.1.15.2's collisions).
    Feeds:   deploy/restart_changed (a full apply), dns/apply_dns (DNS' own Apply), dns/publish_plan_records
             (Sync now), setup/start_services."""
    if not same_domain(v):
        return None
    zone = str(v["domain"]).lower()
    if context is None:
        context = {"link_delegations": link_delegations(v)}
    result = request({"op": "publish", "records": wanted_records(v, context)}, container)
    names = [zone if n == "@" else f"{n}.{zone}" for n in result["added"] + result["changed"] + result["removed"]]
    flushed = flush(v, {"trees": [], "names": names})
    if result["clashes"]:
        raise NotAllPublished("not published in the domain's zone: " + "; ".join(
            result["clashes"][n] for n in sorted(result["clashes"])) + ". The other records were published")
    return {"added": result["added"], "changed": result["changed"], "removed": result["removed"],
            "same": result["same"], "flushed": flushed["flushed"], "flush_error": flushed["error"]}
