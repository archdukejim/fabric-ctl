from all_machines import all_machines
from dns_record import pack_record
from read_zone import read_zone
from write_zone_node import write_zone_node
from zone_publish_plan import APEX, APEX_KEPT, zone_publish_plan
from zone_published import read_published, write_published


def publish_zone(samdb, lp, records):
    """Purpose: fabric's records written into AD's zone for the domain, in same-domain mode (manual 1.4.1.15.2): what
             is new added, what differs changed, what the publisher wrote before and fabric holds no longer removed;
             a name AD or a machine holds is skipped and named, the rest published. Every record is packed before
             anything is written, so a malformed one changes nothing. The list of the publisher's names is written
             before the first record and after the last (zone_publish_plan), so a run that stops part way is
             finished by the next; a second run writes nothing.
    Inputs:  samdb — SamDB (as the system); lp — its loadparm (the realm is the zone); records — dict, name ->
             list of [type, value], the zone's records as fabric's settings hold them.
    Returns: {"added", "changed", "removed": sorted names; "same": how many were left as they are; "clashes":
             name -> reason}.
    Fails:   ValueError for a record that cannot be packed (nothing written); ldb.LdbError for a change AD refuses.
    Feeds:   zone_tool."""
    zone = lp.get("realm").lower()
    held = read_zone(samdb, zone)
    published = read_published(samdb)
    machines = [str(m["sAMAccountName"][0]).rstrip("$") for m in all_machines(samdb, attrs=["sAMAccountName"])]
    plan = zone_publish_plan(records, {n: [(k, v) for k, v, _ in rs] for n, rs in held.items()}, published, machines)
    writes = {}
    for name, wanted in {**plan["add"], **plan["change"]}.items():
        if name == APEX:             # the DC's own records there stay exactly as they are
            kept = [raw for kind, _, raw in held.get(APEX, []) if kind in APEX_KEPT]
            writes[name] = kept + [pack_record(k, v) for k, v in wanted if k not in APEX_KEPT]
        else:
            writes[name] = [pack_record(k, v) for k, v in wanted]
    write_published(samdb, plan["claim"])
    for name, values in writes.items():
        write_zone_node(samdb, zone, name, values)
    for name in plan["remove"]:
        write_zone_node(samdb, zone, name, [])
    write_published(samdb, plan["final"])
    return {"added": sorted(plan["add"]), "changed": sorted(plan["change"]), "removed": plan["remove"],
            "same": len(plan["same"]), "clashes": plan["clash"]}
