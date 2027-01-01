import copy

from fabriclib.common.errors import ValidationError
from fabriclib.dns.ad_zone.check_domain_keys import check_domain_keys
from fabriclib.dns.common.drop_previous_own import drop_previous_own
from fabriclib.dns.constants import RECORD_TYPES
from fabriclib.dns.normalize_acl_policies import normalize_acl_policies
from fabriclib.dns.normalize_tsig_keys import normalize_tsig_keys

MAIN = "dynamic_zone_var"                       # the domain's own zone in `dns:`
TARGETS = ("canonical", "exchange", "target")   # the fields of a record that name another host
THERE = "one of that name is there already, and is left as it is"
# same-domain mode: the domain's own name is the DC's for these types (2.1.4 "apex records", manual 1.4.1.15.2)
DC_TYPES = ("A", "AAAA", "CNAME")
DC_NAME = ("in same-domain mode the domain's own name answers with the domain controller's address: an address "
           "or alias there is not carried (give the service a name of its own)")


def _full(name, zone):
    """Purpose: a record's name or target in full, as a zone file reads it: without a dot at the end it is inside
             the zone.
    Inputs:  name — str ("web", "@", "mail.example.com."); zone — the zone's name.
    Returns: str, lower case, no dot at the end.
    Fails:   never.
    Feeds:   _stale_in."""
    name = str(name or "").strip().lower()
    if name.endswith("."):
        return name[:-1]
    return zone if name in ("@", "") else f"{name}.{zone}"


def _under(name, domains):
    """Purpose: whether a name is one of these domains or inside one.
    Inputs:  name — a full name; domains — the domains.
    Returns: the domain it is in, or None.
    Fails:   never.
    Feeds:   _stale_in, merge_dns."""
    return next((d for d in domains if name == d or name.endswith("." + d)), None)


def _stale_in(rec, zone, stale):
    """Purpose: the old domain a record names: its own name, or the host it points at.
    Inputs:  rec — a record of `dns:`; zone — the zone it goes into; stale — the domains that no longer exist.
    Returns: that domain, or None.
    Fails:   never.
    Feeds:   _merge_zone."""
    names = [_full(rec.get("name"), zone)] + [_full(rec[f], zone) for f in TARGETS if rec.get(f)]
    return next((d for d in (_under(n, stale) for n in names) if d), None)


def _merge_zone(key, name, mine, theirs, stale, refuse, added, listed, dc_name=False):
    """Purpose: one zone's records and settings carried into the zone here: a record is added when no record of its
             type and name is here (and no alias clashes with it); the zone's other settings (its splits, its
             options) when it has none of that name here.
    Inputs:  key — the zone's key in `dns:`; name — its name; mine — the zone here, changed in place; theirs — the
             source's; stale — the old domains; refuse — merge_dns's; added, listed — the two lists, appended to;
             dc_name — True for the domain's zone in same-domain mode, whose own name answers with the DC's
             address (manual 1.4.1.15.2): an address or alias there is listed with that reason.
    Returns: None.
    Fails:   never.
    Feeds:   merge_dns."""
    had = {(t, str(r.get("name") or "").lower()) for t in RECORD_TYPES for r in mine.get(t) or []}
    names, aliases = {n for _, n in had}, {n for t, n in had if t == "CNAME"}
    for attr, value in theirs.items():
        if attr in RECORD_TYPES:
            continue
        if attr not in mine:
            mine[attr] = copy.deepcopy(value)
            added.append(f"{attr} of {name}")
        elif mine[attr] != value:
            listed.append((f"{attr} of {name}", "set differently here, and left as it is"))
    for rtype in RECORD_TYPES:
        for rec in theirs.get(rtype) or []:
            if rec in (mine.get(rtype) or []):
                continue                                        # the same record: carried before, or made here
            label = str(rec.get("name") or "").lower()
            what = f"{rtype} {label} of {name}"
            old = _stale_in(rec, name, stale)
            if old:
                listed.append((what, f"it names {old}, which the new install does not have"))
            elif dc_name and label in ("@", "") and rtype in DC_TYPES:
                listed.append((what, DC_NAME))
            elif (rtype, label) in had or (rtype == "CNAME" and label in names) or \
                    (rtype != "CNAME" and label in aliases):
                listed.append((what, THERE))
            else:
                try:
                    refuse(key, rtype, label)
                except ValidationError as exc:
                    listed.append((what, str(exc)))
                    continue
                mine.setdefault(rtype, []).append(copy.deepcopy(rec))
                added.append(what)


def _allowed(new, keys=(), policies=None):
    """Purpose: whether this install's mode takes a TSIG key or an ACL's policy (same-domain mode refuses one that
             may change any name of the domain, manual 1.4.1.15.4).
    Inputs:  new — this install's settings (domain, ad_domain); keys — normalized TSIG keys to try; policies —
             normalized policies to try.
    Returns: "" when it does, else why not.
    Fails:   never.
    Feeds:   merge_dns."""
    try:
        check_domain_keys({"domain": new.get("domain"), "ad_domain": new.get("ad_domain"), "tsig_keys": list(keys),
                           "bind_acl_policies": policies or {}, "dns": {}})
    except ValidationError as exc:
        return str(exc)
    return ""


def merge_dns(new, old, old_secrets, refuse=lambda key, rtype, name: None):
    """Purpose: the carry-over's `dns` part as a change to the settings (manual 1.3.7.16.2, 1.3.7.NEW-file): the
             source's zones, records, TSIG keys, ACLs and linked zones added to this install's where nothing of
             the same name is here. Nothing here is changed or removed, so a second run adds nothing.
    Inputs:  new — this install's vars.yaml (not changed); old — the source's vars.yaml whole (its domain,
             ad_domain, hostname and dns_fabric_own say which names were fabric's own and which domain is gone);
             old_secrets — the source's own secrets ({"tsig_secrets": {name: secret}}), or None when they were
             not read (a plan: no key is then said to lack its secret); refuse — callable(zone key,
             type, name) raising ValidationError for a record this install's mode does not take (same-domain
             mode: refuse_held_name), default none.
    Returns: (data, secrets, added, listed): data — new with the additions, a deep copy; secrets — {"tsig_secrets":
             {name: secret}} to save for the keys added; added — [str] what was added; listed — [(what, why)] what
             was left: there already under the same name, naming the old AD domain (or the old domain, when the
             new one differs), one of the old install's own names (dropped without a line: the new install makes
             its own), or refused by this install's mode.
    Fails:   ValidationError from drop_previous_own, normalize_tsig_keys or normalize_acl_policies when the
             source's settings are not fabric's.
    Feeds:   carryover/carry_dns, carryover/plan_carry_over."""
    data = copy.deepcopy(new)
    old_ad = str(old.get("ad_domain") or "").lower().rstrip(".")
    old = drop_previous_own(old)                 # without the names the old install's last render added as its own
    domain, old_domain = (str(x.get("domain") or "").lower().rstrip(".") for x in (new, old))
    new_ad = str(new.get("ad_domain") or "").lower().rstrip(".")
    here = {domain, new_ad}
    stale = [d for d in dict.fromkeys((old_ad, old_domain)) if d and d not in here]
    added, listed, secrets = [], [], {}
    for key, theirs in (old.get("dns") or {}).items():
        if not isinstance(theirs, dict):
            continue
        if not isinstance(data.get("dns"), dict):
            data["dns"] = {}
        name = domain if key == MAIN else str(key).lower()
        if key != MAIN and (_under(name, stale) or name in here):
            listed.append((f"zone {name}", "it is the old install's own domain" if _under(name, stale)
                           else "it is this install's own domain"))
            continue
        if key not in data["dns"]:
            data["dns"][key] = {}
            added.append(f"zone {name}")
        _merge_zone(key, name, data["dns"][key], theirs, stale, refuse, added, listed,
                    dc_name=key == "dynamic_zone_var" and new_ad == domain)

    have = {k.get("name"): k for k in data.get("tsig_keys") or []}
    keys, _ = normalize_tsig_keys(copy.deepcopy(old.get("tsig_keys") or []), old_domain or domain)
    for raw, key in zip(old.get("tsig_keys") or [], keys):
        what = f"TSIG key {key['name']}"
        entry = {k: v for k, v in raw.items() if k != "secret"}
        zone = str(key.get("domain") or "").lower()
        if zone == old_domain and old_domain != domain:          # the domain's own zone, under its new name
            entry["domain"] = key["domain"] = domain
        if key["name"] in have:
            if have[key["name"]] != entry:
                listed.append((what, THERE))
            continue
        if _under(zone, [d for d in stale if d != old_domain]):
            listed.append((what, f"it writes {zone}, which the new install does not have"))
            continue
        why = _allowed(new, keys=[key])
        if why:
            listed.append((what, why))
            continue
        data.setdefault("tsig_keys", [])
        data["tsig_keys"] = [*(data["tsig_keys"] or []), entry]
        added.append(what)
        secret = ((old_secrets or {}).get("tsig_secrets") or {}).get(key["name"])
        if secret:
            secrets[key["name"]] = secret
        elif old_secrets is not None:
            listed.append((what, "its secret is not in the file: it is added with a new one, and its clients need "
                           "that one"))

    policies = normalize_acl_policies(old.get("bind_acl_policies"), old_domain or domain)
    for acl, raw in (old.get("bind_acl_policies") or {}).items():
        what = f"ACL policy {acl}"
        mine = data.get("bind_acl_policies") or {}
        if acl in mine:
            if mine[acl] != raw:
                listed.append((what, THERE))
            continue
        why = _allowed(new, policies={acl: policies[acl]})
        if why:
            listed.append((what, why))
            continue
        data["bind_acl_policies"] = {**mine, acl: copy.deepcopy(raw)}
        added.append(what)

    for acl, entries in (old.get("bind_acls") or {}).items():
        mine = data.get("bind_acls") or {}
        fresh = [e for e in entries or [] if e not in (mine.get(acl) or [])]
        if fresh:
            data["bind_acls"] = {**mine, acl: [*(mine.get(acl) or []), *fresh]}
            added.append(f"ACL {acl}: {', '.join(map(str, fresh))}")

    links = {str(e.get("zone") or "").lower(): e for e in data.get("linked_zones") or []}
    for link in old.get("linked_zones") or []:
        zone = str(link.get("zone") or "").lower()
        what = f"linked zone {zone}"
        if zone in links:
            if links[zone] != link:
                listed.append((what, THERE))
        elif _under(zone, stale) or zone in here:
            listed.append((what, "it is the old install's own domain" if _under(zone, stale)
                           else "it is this install's own domain"))
        else:
            data["linked_zones"] = [*(data.get("linked_zones") or []), copy.deepcopy(link)]
            added.append(what)
    return data, ({"tsig_secrets": secrets} if secrets else {}), added, listed
