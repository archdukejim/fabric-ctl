from fabriclib.dns.constants import RECORD_TYPES
from fabriclib.dns.zone_name import zone_name


def names_under(v, zone):
    """Purpose: the records fabric's zones already hold at or under a zone to be linked (manual 1.4.1.14): the link
             would hide them.
    Inputs:  v — settings (dns: each zone's records, its splits' and its `ns` record); zone — the zone to be linked.
    Returns: sorted list of str, "<name> (<type>)".
    Fails:   never.
    Feeds:   link_refused."""
    out = set()
    for key, recs in (v.get("dns") or {}).items():
        home = zone_name(v, key).lower()
        if not isinstance(recs, dict) or not zone.endswith("." + home):
            continue
        rows = [(t, r) for tab in [recs, *(recs.get("splits") or [])] for t in RECORD_TYPES for r in tab.get(t) or []]
        if recs.get("zone_authority"):
            rows.append(("A", {"name": "ns"}))
        for rtype, rec in rows:
            name = str(rec.get("name") or "").lower()
            fqdn = home if name in ("", "@") else f"{name}.{home}"
            if fqdn == zone or fqdn.endswith("." + zone):
                out.add(f"{fqdn} ({rtype})")
    return sorted(out)
