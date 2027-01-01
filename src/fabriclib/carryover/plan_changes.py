import copy

from fabriclib.common.errors import ValidationError
from fabriclib.ipam.check_address import check_address
from fabriclib.ipam.check_block import check_block
from fabriclib.ipam.check_range import check_range
from fabriclib.ipam.check_subnet import check_subnet
from fabriclib.ipam.check_vlan import check_vlan
from fabriclib.ipam.common.vlan_refs import vlan_label, vlan_ref
from fabriclib.ipam.options.check_option_set import check_option_set
from fabriclib.ipam.rules.access_table import access_table
from fabriclib.ipam.rules.check_cut_off import check_cut_off
from fabriclib.ipam.rules.constants import ANY, FABRIC, SERVICES
from fabriclib.ipam.rules.rule_networks import rule_networks

THERE = "one of that name is there already, and is left as it is"
SETS = ("options", "option_defs", "client_classes")
AGAIN = "set them again in the console's Networks tab (Access)"


def _holds(option_set):
    """Purpose: whether an option set holds anything.
    Inputs:  option_set — {"options", "option_defs", "client_classes"}, or None.
    Returns: bool.
    Fails:   never.
    Feeds:   plan_changes."""
    return any((option_set or {}).get(k) for k in SETS)


def _options(old, here, key, site, label, defs, changes, added, listed):
    """Purpose: one DHCP option set carried (manual 1.3.7.17): written when the set here is empty, checked as
             an edit of it is; listed when the set here holds anything else.
    Inputs:  old, here — the source's set and this install's (None: not made yet); key — "domain" or the
             site's name; site — this site; label — what to call it; defs — the definitions in force above
             it; changes, added, listed — appended to.
    Returns: None.
    Fails:   never (a set the check refuses is listed).
    Feeds:   plan_changes."""
    if not _holds(old):
        return
    want = {k: (old or {}).get(k) or [] for k in SETS}
    if _holds(here):
        if {k: (here or {}).get(k) or [] for k in SETS} != want:
            listed.append((label, "the set here holds other options, and is left as it is"))
        return
    if here is None:                    # the domain's set, before the root's convergence made it (1.10.4.32)
        listed.append((label, "the set is not in the domain yet: run `sudo fabricctl --apply`, then this part again"))
        return
    try:
        checked = check_option_set(want, defs, label)
    except ValidationError as exc:
        listed.append((label, str(exc)))
        return
    changes.append({"do": "set", "what": "options", "site": site, "key": key, "fields": checked})
    added.append(label)


def _entries(old_sub, target, site, work, records, changes, added, listed):
    """Purpose: the ranges and addresses below one carried subnet, each checked against the subnet as it stands.
    Inputs:  old_sub — the source's subnet; target — the subnet here (its ranges and addresses appended to); site
             — this site; work — this site's plan with what the run adds; records — the names the settings give
             this site's zone; changes, added, listed — appended to.
    Returns: None.
    Fails:   never (an entry a rule refuses is listed).
    Feeds:   plan_changes."""
    name = target["name"]
    for r in old_sub.get("ranges") or []:
        what = f"range {r.get('first')}-{r.get('last')} of {name}"
        if any((x["kind"], x["first"], x["last"]) == (r.get("kind"), r.get("first"), r.get("last"))
               for x in target["ranges"]):
            continue
        try:
            rng = check_range({k: r.get(k) for k in ("kind", "first", "last", "notes")}, target)
        except ValidationError as exc:
            listed.append((what, str(exc)))
            continue
        target["ranges"].append(rng)
        changes.append({"do": "add", "what": "range", "site": site, "subnet": name,
                        "key": f"{rng['kind']}-{rng['first']}", "fields": rng})
        added.append(what)
    for a in old_sub.get("addresses") or []:
        what = f"address {a.get('ip')} of {name}"
        have = next((x for x in target["addresses"] if x["ip"] == a.get("ip")), None)
        if have is not None:
            if (have.get("kind"), have.get("mac") or "") != (a.get("kind"), a.get("mac") or ""):
                listed.append((what, THERE))
            continue
        try:
            addr, _ = check_address({k: a.get(k) for k in ("ip", "kind", "name", "mac", "owner", "notes", "dns",
                                                           "options")}, target, work)
            if addr["dns"] and addr["name"] in records:
                raise ValidationError(f"the settings already name {addr['name']} in this site's zone (dns:)")
        except ValidationError as exc:
            listed.append((what, str(exc)))
            continue
        target["addresses"].append(addr)
        changes.append({"do": "add", "what": "address", "site": site, "subnet": name, "key": addr["ip"],
                        "fields": {**addr, **({"netboot": a["netboot"]} if a.get("netboot") else {})}})
        added.append(what)


def _rules(v, old, plan, work, changes, added, listed):
    """Purpose: the old site's access table carried (manual 1.3.7.17, 1.10.4.48.10; the owner, 2027-01-01): its
             kept rows written as this site's, when this site keeps none yet and the table they make leaves the
             host's VLAN its SSH and console (check_cut_off, 2.1.10.57: what every change of the table must
             pass; a carry-over never forces it). A row for a network this site's plan does not have under the
             same name after the carry is listed and left out. A site that already keeps the same table is
             left without a word (a second run); one that keeps another is listed.
    Inputs:  v — this install's vars (host_ip, lan_cidr: the host's VLAN); old — the old site's plan; plan — this
             site's as it was; work — this site's with what this run adds; changes, added, listed — appended to.
    Returns: None.
    Fails:   never.
    Feeds:   plan_changes."""
    if not old.get("rules_kept"):
        return                                  # nothing was ever set there: this site's own defaults stand
    what = "the site's access rules"
    names = {vlan_ref(x): x.get("name") for x in old.get("vlans") or []}
    known = {vlan_ref(x) for x in work.get("vlans") or [] if names.get(vlan_ref(x)) == x.get("name")}
    rows, unknown = [], []
    for row in old.get("rules") or []:
        net = str((row or {}).get("net") or "")
        if net not in known | {FABRIC, ANY}:
            unknown.append((f"the access rules of {net or 'a network without a name'}",
                            "that network is not in this site's plan under the same name"))
            continue
        rows.append({"net": net, **{s: "allow" if row.get(s) == "allow" else "deny" for s in SERVICES}})
    host_vlan = rule_networks(v, work)["host_vlan"]
    after = access_table({**work, "rules": rows, "rules_kept": True}, host_vlan)
    listed.extend(unknown)
    if plan.get("rules_kept"):
        if access_table({**work, "rules": plan.get("rules") or [], "rules_kept": True}, host_vlan) != after:
            listed.append((what, "access rules are set here already, and are left as they are"))
        return
    cut = check_cut_off(after, host_vlan)
    if cut:
        listed.append((what, f"not carried: here {cut.split(': the host would be')[0]}; {AGAIN}"))
        return
    changes.append({"do": "set", "what": "rules", "site": work["site"], "fields": {"rules": rows}})
    added.append(f"the site's access rules ({len(rows)} network{'' if len(rows) == 1 else 's'} with rules of "
                 "their own)")


def plan_changes(v, old, plan, read, org):
    """Purpose: the carry-over's `plan` part as one change to this site's address plan (manual 1.3.7.16.2,
             1.3.7.17): the old site's number, VLANs, subnets, ranges, addresses and option sets that are
             not here, each checked by the plan's own rules (1.10.4.3.2) against the plan as it stands with what
             this run adds, and its access rules when this site keeps none (_rules). Nothing here is changed
             or removed: what is here under the same name is left, and listed when it differs; an entry a rule
             refuses is listed with the rule's own words.
    Inputs:  v — this install's vars (fabric_subnet; host_ip, lan_cidr; dns: the settings' own records of this
             site's zone); old —
             the old site's plan (site_plan's, from the file); plan — this site's (site_plan's); read —
             read_plan's result here (its sites, for the number); org — every site's networks
             (read_address_plan), for the overlap rule.
    Returns: (changes for write_plan, added [str], listed [(what, why)]).
    Fails:   never for a plan that is site_plan's.
    Feeds:   carryover/carry_plan."""
    site, work, org = plan["site"], copy.deepcopy(plan), list(org)
    changes, added, listed = [], [], []
    zone = ((v.get("dns") or {}).get("dynamic_zone_var") or {}).get("A") or []
    records = {str(r.get("name") or "").lower() for r in zone}
    if old.get("block") is not None and plan.get("block") is None:
        try:
            number = check_block(old["block"], read.get("sites") or [], site)
            changes.append({"do": "set", "what": "block", "site": site, "fields": {"block": number}})
            added.append(f"the site's number {number}")
        except ValidationError as exc:
            listed.append(("the site's number", str(exc)))
    elif old.get("block") is not None and old["block"] != plan["block"]:
        listed.append(("the site's number", f"it is {plan['block']} here (it was {old['block']}): left as it is"))
    for vl in old.get("vlans") or []:
        what = f"{vlan_label(vl)} ({vl.get('name')})"
        have = next((x for x in work["vlans"] if (x["id"], x.get("location") or "")
                     == (vl.get("id"), vl.get("location") or "")), None)
        if have is not None:
            if have["name"] != vl.get("name"):
                listed.append((what, THERE))
            continue
        try:
            vlan = check_vlan({k: vl.get(k) for k in ("id", "location", "name", "purpose", "access", "notes")}, work)
        except ValidationError as exc:
            listed.append((what, str(exc)))
            continue
        work["vlans"].append(vlan)
        changes.append({"do": "add", "what": "vlan", "site": site, "key": vlan_ref(vlan), "fields": vlan})
        added.append(what)
    for s in old.get("subnets") or []:
        what = f"subnet {s.get('name')} ({s.get('cidr')})"
        below = len(s.get("ranges") or []) + len(s.get("addresses") or [])
        lost = f" (the {below} ranges and addresses below it are not carried)" if below else ""
        have = next((x for x in work["subnets"] if x["name"] == s.get("name") or x["cidr"] == s.get("cidr")), None)
        if have is not None and (have["name"], have["cidr"]) != (s.get("name"), s.get("cidr")):
            listed.append((what, f"{have['name']} ({have['cidr']}) is here, and is left as it is{lost}"))
            continue
        if have is None:
            key = (s.get("vlan"), s.get("location") or "")
            vlan = next((x for x in work["vlans"] if (x["id"], x.get("location") or "") == key), None)
            legacy = next((n for n in work.get("networks") or [] if n["name"] == s.get("name")), None)
            try:
                if vlan is None:
                    raise ValidationError(f"its VLAN {s.get('vlan')} is not in this site's plan")
                if legacy and legacy["cidr"] != s.get("cidr"):
                    raise ValidationError(f"the name {s.get('name')} is this site's network {legacy['cidr']}")
                sub = check_subnet({k: s.get(k) for k in ("name", "cidr", "vlan", "gateway", "dhcp", "relay",
                                                           "notes", "allow_overlap")}, work, site, org,
                                   v.get("fabric_subnet") or "10.255.0.0/24",
                                   current=s.get("name") if legacy else None)
            except ValidationError as exc:
                listed.append((what, f"{exc}{lost}"))
                continue
            taken = {x.get("id") for x in work["subnets"]}
            sub.update(kind="dhcp" if sub["dhcp"] else "subnet", options=s.get("options") or [],
                       id=s["id"] if s.get("id") and s["id"] not in taken else max([i or 0 for i in taken] + [0]) + 1)
            if vlan.get("location"):
                sub["location"] = vlan["location"]
            changes.append({"do": "set" if legacy else "add", "what": "subnet", "site": site, "key": sub["name"],
                            "fields": {**sub, **({"netboot": s["netboot"]} if s.get("netboot") else {})}})
            have = {**sub, "ranges": [], "addresses": []}
            work["subnets"].append(have)
            org.append({"site": site, "name": sub["name"], "cidr": sub["cidr"], "kind": sub["kind"],
                        "allow_overlap": sub["allow_overlap"]})
            added.append(what)
        _entries(s, have, site, work, records, changes, added, listed)
    domain = old.get("domain_options")
    _options(domain, plan.get("domain_options"), "domain", site, "the domain's DHCP options", None, changes, added,
             listed)
    defs = ((domain if not _holds(plan.get("domain_options")) else plan.get("domain_options")) or {}).get(
        "option_defs") or []
    _options(old.get("site_options"), plan.get("site_options"), site, site, "the site's DHCP options", defs,
             changes, added, listed)
    _rules(v, old, plan, work, changes, added, listed)
    return changes, added, listed
