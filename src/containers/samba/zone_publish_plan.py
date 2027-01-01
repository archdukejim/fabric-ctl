"""The publisher's plan in same-domain mode (manual 1.4.1.15.2): given the records fabric wants in the domain's own
zone, what AD's zone holds and the names the publisher wrote before, what to add, change, remove and leave alone.
Pure: no directory is read or written here, so it is tested without a DC."""

# names of the zone that are AD's own whatever they hold: the partitions' and the forest's
AD_OWN = ("_msdcs", "_sites", "domaindnszones", "forestdnszones")
# the domain's own name is shared: these types there are the DC's (and an alias cannot stand at a zone's top);
# every other type there is the publisher's to add beside them (2.1.4.NEW-apex-records)
APEX, APEX_KEPT = "@", ("A", "AAAA", "NS", "SOA", "CNAME")
# labels AD keeps its own service records under; a record of fabric's may sit beside them, never on one AD holds
AD_SERVICE = ("_tcp", "_udp")


def _name(name):
    """Purpose: a record's name as the zone compares it: no case, no dot at the end.
    Inputs:  name — str, relative to the zone ("pc7", "_http._tcp", "@").
    Returns: str.
    Fails:   never.
    Feeds:   zone_publish_plan."""
    return str(name).strip().rstrip(".").lower()


def _ad_own(name):
    """Purpose: whether a name is one AD keeps for itself whatever the zone holds now.
    Inputs:  name — str, as _name gives it.
    Returns: bool.
    Fails:   never.
    Feeds:   zone_publish_plan."""
    return name in AD_OWN + AD_SERVICE or any(name.endswith("." + own) for own in AD_OWN)


def _apex(want, have, mine, plan):
    """Purpose: the domain's own name, which the DC and the publisher share: the DC's records stay as they are, and
             the publisher's are added, changed and removed beside them.
    Inputs:  want — set of (type, value) wanted at the name; have — frozenset the name holds; mine — whether the
             publisher wrote there before; plan — the plan, added to.
    Returns: bool, whether the name is on the publisher's list after this publish.
    Fails:   never.
    Feeds:   zone_publish_plan."""
    kept = frozenset(r for r in have if r[0] in APEX_KEPT)
    # a record of those types the DC already holds exactly is nothing to write and no clash: on a host that runs
    # a DC, fabric's own address at the domain's name is the DC's (found by the first sandbox run in the mode)
    refused = sorted({kind for kind, value in want if kind in APEX_KEPT and (kind, value) not in have})
    ours = frozenset(r for r in want if r[0] not in APEX_KEPT)
    if refused:
        plan["clash"][APEX] = (f"`{APEX}` (the domain itself) keeps its {', '.join(refused)} "
                               f"record{'s' if len(refused) > 1 else ''} as the DC's")
    if not mine and have - kept:
        if ours:
            plan["clash"][APEX] = f"`{APEX}` (the domain itself) holds records fabric did not write"
        return False
    if kept | ours != have:
        plan["change"][APEX] = sorted(kept | ours)
    elif ours:
        plan["same"].append(APEX)
    return bool(ours)


def _records(records):
    """Purpose: a name's records as a set that compares: each a (type, value) pair, the type in capitals.
    Inputs:  records — iterable of (type, value).
    Returns: frozenset of (str, str).
    Fails:   never.
    Feeds:   zone_publish_plan."""
    return frozenset((str(kind).upper(), str(value)) for kind, value in records)


def zone_publish_plan(wanted, held, published, machines=()):
    """Purpose: what one publish does to AD's zone. The publisher owns only the names it wrote: a wanted name that
             AD or a machine holds and the publisher never wrote is a clash, skipped and named; a name it wrote and
             fabric no longer wants is removed; a name it never wrote is never touched. The domain's own name
             (`@`) is the one shared name: its A, AAAA, NS and SOA records are the DC's and stay, and the publisher's
             other records stand beside them (2.1.4.NEW-apex-records). `claim` is written to the
             zone's node before any record and `final` after the last, so a run that stops part way is finished by
             the next: a name is on the list before its record exists and until its record is gone.
    Inputs:  wanted — dict, name -> iterable of (type, value), the zone's records as vars.yaml holds them after the
             render; held — dict, name -> iterable of (type, value), every live record of AD's zone; published —
             iterable of names the publisher wrote before (zone_published); machines — iterable of the joined
             machines' names, to say whose a clashing name is.
    Returns: dict: add, change (name -> sorted list of (type, value) to write as the name's whole record set; for
             `@`, the DC's records it holds among them),
             remove (sorted names whose records go), same (sorted names left as they are), clash (name -> reason),
             claim and final (sorted names: the list to write first, and last).
    Fails:   never.
    Feeds:   publish_zone (the DC's operation), tests/samba/zone_publish_plan_test.py."""
    want = {}
    for name, records in wanted.items():
        want.setdefault(_name(name), set()).update(_records(records))
    have = {_name(name): _records(records) for name, records in held.items()}
    have = {name: records for name, records in have.items() if records}
    mine = {_name(name) for name in published}
    joined = {_name(name) for name in machines}
    plan = {"add": {}, "change": {}, "remove": [], "same": [], "clash": {}}
    apex = _apex(want.pop(APEX, set()), have.get(APEX, frozenset()), APEX in mine, plan)
    for name in sorted(want):
        records = sorted(want[name])
        if _ad_own(name):
            plan["clash"][name] = f"`{name}` is a name AD itself keeps"
        elif name not in mine and name in have:
            plan["clash"][name] = (f"`{name}` is a joined machine's own name" if name in joined
                                   else f"`{name}` is a name AD already holds")
        elif name not in have:
            plan["add"][name] = records
        elif have[name] != frozenset(records):
            plan["change"][name] = records
        else:
            plan["same"].append(name)
    kept = (set(want) - set(plan["clash"])) | ({APEX} if apex else set())
    plan["same"].sort()
    plan["remove"] = sorted(name for name in mine - kept if name in have and name != APEX and not _ad_own(name))
    plan["claim"] = sorted(mine | kept)
    plan["final"] = sorted(kept)
    return plan
