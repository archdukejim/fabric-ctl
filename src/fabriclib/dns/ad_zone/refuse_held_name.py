from fabriclib.common.errors import ValidationError
from fabriclib.dns.ad_zone.challenge_zones import PREFIX
from fabriclib.dns.ad_zone.zone_request import zone_request
from fabriclib.samba.same_domain import same_domain

# what the domain's own name keeps as the DC's (zone_publish_plan's APEX_KEPT, which a person can add: no SOA or NS)
APEX_KEPT = ("A", "AAAA", "CNAME")
# names of the zone that are AD's own whatever they hold (zone_publish_plan's AD_OWN and AD_SERVICE)
AD_OWN = ("_msdcs", "_sites", "domaindnszones", "forestdnszones", "_tcp", "_udp")


def refuse_held_name(data, key, rtype, name, request=zone_request):
    """Purpose: in same-domain mode, a record of the domain refused when it is added or renamed, before it is saved,
             if the publisher would leave it out (manual 1.4.1.15.2's collisions): its name is a joined machine's,
             or one AD holds, or the domain's own name with a type the DC keeps, or a certificate's challenge name
             (1.4.1.15.4). The publisher refuses the same at the apply; here the person hears it while they type
             it. A DC that does not answer refuses nothing here: the apply names the clash then.
    Inputs:  data — vars.yaml (domain, ad_domain); key — the zone's key in `dns:` (only dynamic_zone_var, the
             domain's own zone, is checked); rtype — the record's type; name — its name, relative to the zone or
             `@`; request — the call to the DC (tests give their own).
    Returns: None.
    Fails:   ValidationError naming the name, whose it is, and what to do.
    Feeds:   dns/add_record, dns/update_record."""
    if key != "dynamic_zone_var" or not same_domain(data):
        return
    domain = str(data["domain"]).lower().rstrip(".")
    label = str(name or "").strip().rstrip(".").lower()
    label = label[:-len(domain) - 1] if label.endswith("." + domain) else label
    label = "@" if label in ("", domain) else label
    if label == "@":
        if rtype in APEX_KEPT:
            raise ValidationError(f"{domain} itself keeps its {rtype} record as the domain controller's: in "
                                  "same-domain mode the domain's own name answers with the domain controllers' "
                                  "addresses (manual 1.4.1.15.2). Use a name under it; MX, TXT and SRV records "
                                  "can be added at the domain's own name")
        return
    if PREFIX in label.split("."):
        raise ValidationError(f"{label}.{domain} is a certificate's challenge name: in same-domain mode it is "
                              "answered by a zone of its own that only its key writes (manual 1.4.1.15.4). To "
                              "prove the name by DNS, give a TSIG key that record")
    if label in AD_OWN or any(label.endswith("." + own) for own in AD_OWN[:4]):
        raise ValidationError(f"{label}.{domain} is the directory's own: AD keeps its service records there "
                              "(manual 1.4.1.15.2). Use another name")
    try:
        holders = request({"op": "holders"})
    except ValidationError:
        return                                  # the DC does not answer: the apply's publish names a clash
    if label in holders.get("machines") or []:
        raise ValidationError(f"{label}.{domain} is a joined machine's own name: the directory keeps its address "
                              "as the machine registers it (manual 1.4.1.15.2). Use another name, or an alias "
                              "(CNAME) of another name that points at it")
    if label in holders.get("ad") or []:
        raise ValidationError(f"{label}.{domain} is a name the directory already holds, which fabric did not "
                              "write (manual 1.4.1.15.2). Use another name")
