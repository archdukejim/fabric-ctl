from fabriclib.samba.same_domain import same_domain

PREFIX = "_acme-challenge"


def _grant(zones, record, domain, key, types):
    """Purpose: one key's right added to the challenge zone of one of the domain's names.
    Inputs:  zones — {zone: [{"key", "types"}]}, changed in place; record — the name in the domain (a wildcard's is
             its base name's: `*.apps` proves itself at `_acme-challenge.apps`); domain — the domain; key — the
             TSIG key's name; types — the record types it may write.
    Returns: None.
    Fails:   never.
    Feeds:   challenge_zones."""
    label = str(record).lower().rstrip(".")
    label = label[2:] if label.startswith("*.") else label
    if label in ("", "*", "@"):
        zone = f"{PREFIX}.{domain}"
    else:
        zone = f"{PREFIX}.{label}.{domain}"
    grant = {"key": key, "types": [str(t).upper() for t in types]}
    if grant not in zones.setdefault(zone, []):
        zones[zone].append(grant)


def challenge_zones(v, alias_grants=None):
    """Purpose: in same-domain mode, the small zones of BIND's own that take certificate challenges (manual
             1.4.1.15.4): AD's zone takes no TSIG-signed update, so each name of the domain a key may prove gets
             the file zone `_acme-challenge.<name>.<domain>`, which answers before AD's zone does, and the key is
             granted that one name in it. They follow the keys: made when a key names a record, gone with it. In
             apart mode there are none (the key is granted the name in the domain's own zone).
    Inputs:  v — rendered settings: domain, ad_domain, tsig_keys (normalized: name, domain, records,
             record_types), bind_acl_policies ({acl: {domain, records, record_types}}), bind_acls ({acl: entries});
             alias_grants — {key name: names} a key's records_with_aliases cover now (check_rendered's
             tsig_alias_grants), or None.
    Returns: list of {"zone": str, "grants": [{"key": str, "types": [str]}]}, sorted by zone; [] in apart mode.
    Fails:   never.
    Feeds:   deploy/check_rendered (the render context's `challenge_zones`: BIND's zone list and each zone's
             file), dns/file_zones."""
    if not same_domain(v):
        return []
    domain = str(v["domain"]).lower().rstrip(".")
    zones = {}
    for key in v.get("tsig_keys") or []:
        if str(key.get("domain") or domain).lower() != domain:
            continue
        for record in list(key.get("records") or []) + list((alias_grants or {}).get(key.get("name"), [])):
            _grant(zones, record, domain, key["name"], key.get("record_types") or ["TXT"])
    for acl, policy in (v.get("bind_acl_policies") or {}).items():
        if str(policy.get("domain") or "").lower() != domain:
            continue
        members = [str(e)[4:].replace('"', "").strip() for e in (v.get("bind_acls") or {}).get(acl, [])
                   if isinstance(e, str) and e.startswith("key ")]
        for record in policy.get("records") or []:
            for member in members:
                _grant(zones, record, domain, member, policy.get("record_types") or ["TXT"])
    return [{"zone": zone, "grants": zones[zone]} for zone in sorted(zones)]
