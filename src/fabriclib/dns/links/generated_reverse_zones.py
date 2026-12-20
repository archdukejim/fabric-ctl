from fabriclib.dhcp.dhcp_reverse_zones import dhcp_reverse_zones
from fabriclib.dns.reverse_zones import reverse_zones
from fabriclib.ipam.common.plan_cache import load_plan_cache
from fabriclib.ipam.plan_to_dhcp import plan_to_dhcp


def generated_reverse_zones(v):
    """Purpose: the reverse zones this fabric generates now (manual 1.4.1.14), from the settings' records and the copy
             of the address plan last read: its published addresses, and the subnets DHCP registers names in.
    Inputs:  v — settings (vars.yaml: dns, domain, host_ip, install_kea, dhcp).
    Returns: list of zone names.
    Fails:   OSError or ValueError for a damaged plan copy.
    Feeds:   check_new_link (a link at or above one is refused)."""
    v = dict(v)
    plan = load_plan_cache()
    if plan:
        rendered = plan_to_dhcp(plan)
        v["dns"] = {**(v.get("dns") or {}), "plan.invalid": {"A": rendered["records"]}}
        v["dhcp"] = {**(v.get("dhcp") or {}), "subnets": rendered["subnets"]}
    v["dhcp_reverse_zones"] = dhcp_reverse_zones(v)
    return list(reverse_zones(v)["zones"])
