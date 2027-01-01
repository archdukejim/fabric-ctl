def _name(name, zone):
    """Purpose: a record's owner as the publisher names it: relative to the zone, lower case, "@" for the zone.
    Inputs:  name — str as the settings hold it ("web", "@", "web.lan.example." written in full); zone — the zone.
    Returns: str.
    Fails:   never.
    Feeds:   wanted_records."""
    name = str(name).strip().lower()
    if name.endswith("."):
        name = name[:-1]
        name = "@" if name == zone else name[:-len(zone) - 1] if name.endswith("." + zone) else name
    return name or "@"


def _target(name, zone):
    """Purpose: a record's target in full, as a zone file reads it: a name with no dot at the end is inside the zone.
    Inputs:  name — str ("ca", "@", "mail.example.com."); zone — the zone.
    Returns: str, the full name, lower case, no dot at the end.
    Fails:   never.
    Feeds:   wanted_records."""
    name = str(name).strip().lower()
    if name.endswith("."):
        return name[:-1]
    return zone if name in ("@", "") else f"{name}.{zone}"


def wanted_records(v, context=None):
    """Purpose: the records of the domain's own zone as the publisher takes them in same-domain mode (manual
             1.4.1.15.2): what bind9/data/zone.j2 writes into the zone's file in apart mode, from the same settings,
             each target written in full. Left out: the zone's SOA and its own NS, which are AD's; a federation's
             children, not offered in this mode (1.4.1.15.3). Added: the delegation of each file zone of BIND's
             below the domain (a zone added in the console), which a file zone's parent did not need.
    Inputs:  v — rendered settings: domain, host_ip, dns (the domain's zone under "dynamic_zone_var"), install_kea,
             dhcp (ddns, ddns_subdomain); context — the render's context: link_delegations (or None).
    Returns: dict, name -> list of [type, value], as zone_tool's publish takes them; tests/dns/wanted_records_test.py
             holds it to the template.
    Fails:   never.
    Feeds:   dns/ad_zone/publish_ad_zone."""
    zone = str(v["domain"]).lower().rstrip(".")
    records = (v.get("dns") or {}).get("dynamic_zone_var") or {}
    out = {}

    def add(name, kind, value):
        pair = [kind, str(value)]
        if pair not in out.setdefault(_name(name, zone), []):
            out[_name(name, zone)].append(pair)

    ns = f"ns.{zone}"
    dhcp = v.get("dhcp") or {}
    if v.get("install_kea") and dhcp.get("ddns", True):         # DHCP's names: a file zone of BIND's (2.1.4.1)
        add(dhcp.get("ddns_subdomain") or "dhcp", "NS", ns)
    for key in v.get("dns") or {}:                               # a zone added under the domain: a file zone too
        if key != "dynamic_zone_var" and str(key).lower().endswith("." + zone):
            add(str(key).lower()[:-len(zone) - 1], "NS", ns)
    for link in ((context or {}).get("link_delegations") or {}).get(zone, []):     # a linked zone (1.4.1.14)
        add(link["label"], "NS", f"ns.{str(link['zone']).lower()}")
        for address in link["addresses"]:
            add(f"ns.{link['label']}", "A", address)          # a link's servers are IPv4 (read_link)
    if records.get("zone_authority"):
        add("ns", "A", v["host_ip"])
    for rec in records.get("A") or []:
        add(rec["name"], "A", rec["ip"])
    for rec in records.get("AAAA") or []:
        add(rec["name"], "AAAA", rec["ip"])
    for rec in records.get("CNAME") or []:
        add(rec["name"], "CNAME", _target(rec["canonical"], zone))
    for rec in records.get("MX") or []:
        add(rec["name"], "MX", f"{int(rec['priority'])} {_target(rec['exchange'], zone)}")
    for rec in records.get("TXT") or []:
        add(rec["name"], "TXT", rec["text"])
    for rec in records.get("SRV") or []:
        add(rec["name"], "SRV", f"{int(rec['priority'])} {int(rec['weight'])} {int(rec['port'])} "
                                f"{_target(rec['target'], zone)}")
    return out
