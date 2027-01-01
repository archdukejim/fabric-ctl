"""The carry-over's `plan` part as one change to a site's address plan (manual 1.3.7.16.2, 1.3.7.17), without
a host: the plan's own rules run for real on an old site's plan carried into a new install's. What is added, what
is listed and left, and that a second run adds nothing.
    python3 tests/carryover/plan_changes_test.py"""
import copy
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[0:0] = [os.path.join(REPO, "src")]
from fabriclib.carryover.plan_changes import plan_changes  # noqa: E402

PASS = FAIL = 0


def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"PASS {name}")
    else:
        FAIL += 1
        print(f"FAIL {name} {str(detail)[:900]}")


EMPTY_SET = {"options": [], "option_defs": [], "client_classes": []}
OLD = {
    "site": "lan", "block": 7, "rules_kept": True,
    # rows kept: the things' VLAN reaches DNS and DHCP, the cameras' the console, outside may ping; one row is for
    # a VLAN the plan no longer has, and one names a service this release does not know
    "rules": [{"net": "20", "dns": "allow", "dhcp": "allow", "telnet": "allow"}, {"net": "30", "web": "allow"},
              {"net": "any", "ping": "allow"}, {"net": "99", "dns": "allow"}],
    "vlans": [{"id": 1, "location": "", "name": "lan", "purpose": "the house", "access": "full", "notes": ""},
              {"id": 20, "location": "", "name": "iot", "purpose": "", "access": "guest", "notes": "things"},
              {"id": 30, "location": "", "name": "cams", "purpose": "", "access": "full", "notes": ""}],
    "subnets": [
        {"name": "lan", "cidr": "10.0.0.0/24", "vlan": 1, "location": "", "kind": "dhcp", "gateway": "10.0.0.1",
         "dhcp": True, "id": 4, "relay": "", "notes": "", "allow_overlap": "", "options": [], "netboot": None,
         "ranges": [{"kind": "gateway", "first": "10.0.0.1", "last": "10.0.0.1", "notes": ""},
                    {"kind": "dhcp", "first": "10.0.0.100", "last": "10.0.0.200", "notes": ""}],
         "addresses": [{"ip": "10.0.0.150", "kind": "reservation", "name": "printer", "mac": "AA:BB:CC:00:00:01",
                        "owner": "", "notes": "", "dns": False, "options": [], "netboot": None},
                       {"ip": "10.0.0.20", "kind": "static", "name": "nas", "mac": "", "owner": "pat", "notes": "",
                        "dns": True, "options": [], "netboot": None},
                       {"ip": "10.0.0.21", "kind": "static", "name": "taken", "mac": "", "owner": "", "notes": "",
                        "dns": True, "options": [], "netboot": None},
                       {"ip": "10.0.0.151", "kind": "reservation", "name": "twin", "mac": "aa:bb:cc:00:00:01",
                        "owner": "", "notes": "", "dns": False, "options": [], "netboot": None}]},
        {"name": "iot", "cidr": "10.7.20.0/24", "vlan": 20, "location": "", "kind": "dhcp", "gateway": "10.7.20.1",
         "dhcp": True, "id": 2, "relay": "", "notes": "", "allow_overlap": "", "options": [],
         "netboot": {"preset": "x"}, "ranges": [], "addresses": []},
        {"name": "cams", "cidr": "10.9.9.0/24", "vlan": 30, "location": "", "kind": "subnet", "gateway": "",
         "dhcp": False, "id": None, "relay": "", "notes": "", "allow_overlap": "", "options": [], "netboot": None,
         "ranges": [], "addresses": [{"ip": "10.9.9.5", "kind": "static", "name": "cam1", "mac": "", "owner": "",
                                      "notes": "", "dns": False, "options": [], "netboot": None}]},
        {"name": "ghost", "cidr": "10.7.40.0/24", "vlan": 40, "location": "", "kind": "subnet", "gateway": "",
         "dhcp": False, "id": None, "relay": "", "notes": "", "allow_overlap": "", "options": [], "netboot": None,
         "ranges": [], "addresses": []}],
    "networks": [], "domain_options": dict(EMPTY_SET),
    "site_options": {"options": [{"name": "domain-name-servers", "data": "10.0.0.2"}], "option_defs": [],
                     "client_classes": []},
}
# a new install of another site name: its LAN as convergence wrote it, VLAN 20 under another name, no number
HERE = {"site": "hq", "block": None, "rules": [], "rules_kept": False,
        "vlans": [{"id": 30, "location": "", "name": "lab", "purpose": "", "access": "full", "notes": ""}],
        "subnets": [], "networks": [{"name": "lan", "cidr": "10.0.0.0/24", "kind": "lan", "vlan": None, "notes": "",
                                     "allow_overlap": ""}],
        "domain_options": dict(EMPTY_SET), "site_options": dict(EMPTY_SET)}
READ = {"sites": [{"name": "hq", "created": "x", "block": None}]}
ORG = [{"site": "hq", "name": "lan", "cidr": "10.0.0.0/24", "kind": "lan", "allow_overlap": ""},
       {"site": "branch", "name": "far", "cidr": "10.9.9.0/24", "kind": "subnet", "allow_overlap": ""}]
V = {"site_name": "hq", "host_ip": "10.0.0.2", "lan_cidr": "10.0.0.0/24",
     "dns": {"dynamic_zone_var": {"A": [{"name": "taken", "ip": "10.0.0.99"}]}}}

before = copy.deepcopy(HERE)
changes, added, listed = plan_changes(V, OLD, HERE, READ, ORG)
why = dict(listed)
by = {(c["what"], c.get("key")): c for c in changes}
check("this site's plan is not changed in place", HERE == before)
check("every change names this install's site, whatever the old one was called",
      changes and all(c["site"] == "hq" for c in changes), changes)
check("positive: the site's number is set when this site has none",
      by.get(("block", None), {}).get("fields") == {"block": 7} and "the site's number 7" in added, changes)
check("positive: a VLAN is added with its name, access and notes",
      by[("vlan", "20")]["fields"]["name"] == "iot" and by[("vlan", "20")]["fields"]["access"] == "guest"
      and by[("vlan", "20")]["fields"]["notes"] == "things" and "VLAN 20 (iot)" in added, added)
lan = by.get(("subnet", "lan"), {})
check("positive: the site's own LAN, which convergence wrote, becomes the carried subnet (set, not add)",
      lan.get("do") == "set" and lan["fields"]["cidr"] == "10.0.0.0/24" and lan["fields"]["kind"] == "dhcp", lan)
check("positive: a subnet keeps its Kea id, its gateway and its netboot preset",
      lan["fields"]["id"] == 4 and by[("subnet", "iot")]["fields"]["id"] == 2
      and by[("subnet", "iot")]["fields"]["gateway"] == "10.7.20.1"
      and by[("subnet", "iot")]["fields"]["netboot"] == {"preset": "x"}, by.get(("subnet", "iot")))
check("positive: its ranges and a reservation with its MAC and name are added below it",
      by[("range", "dhcp-10.0.0.100")]["subnet"] == "lan"
      and by[("address", "10.0.0.150")]["fields"]["mac"] == "aa:bb:cc:00:00:01"
      and by[("address", "10.0.0.150")]["fields"]["name"] == "printer"
      and by[("address", "10.0.0.20")]["fields"]["dns"] is True, by.get(("address", "10.0.0.150")))
check("positive: the site's DHCP option set is written when the set here is empty",
      by.get(("options", "hq"), {}).get("fields", {}).get("options", [{}])[0].get("name") == "domain-name-servers",
      by.get(("options", "hq")))
check("the changes come in the order the plan is written: a VLAN before its subnet, a subnet before what is below",
      changes.index(by[("vlan", "20")]) < changes.index(by[("subnet", "iot")])
      and changes.index(lan) < changes.index(by[("range", "dhcp-10.0.0.100")]))
check("negative: a VLAN whose ID is here under another name is listed, and its subnet with what is below it",
      "VLAN 30 (cams)" in why and ("vlan", "30") not in by and ("subnet", "cams") not in by
      and ("address", "10.9.9.5") not in by, listed)
check("negative: a subnet that overlaps another site's network is listed with the rule's own words",
      "overlaps" in why.get("subnet cams (10.9.9.0/24)", "") and "branch" in why["subnet cams (10.9.9.0/24)"]
      and "the 1 ranges and addresses below it are not carried" in why["subnet cams (10.9.9.0/24)"], listed)
check("negative: a subnet whose VLAN was not carried is listed",
      why.get("subnet ghost (10.7.40.0/24)") == "its VLAN 40 is not in this site's plan", listed)
check("negative: a reservation whose MAC another reservation has is listed, not added",
      ("address", "10.0.0.151") not in by and "address 10.0.0.151 of lan" in why, listed)
check("negative: an address whose DNS name the settings already give is listed",
      "settings already name taken" in why.get("address 10.0.0.21 of lan", ""), listed)
ROWS = by[("rules", None)]["fields"]["rules"] if ("rules", None) in by else None
check("positive: the access rules are carried as the site's rows, each with every service allowed or denied, an "
      "unknown service dropped",
      ROWS is not None and {r["net"]: sorted(s for s in r if r[s] == "allow") for r in ROWS}
      == {"20": ["dhcp", "dns"], "any": ["ping"]} and all("telnet" not in r for r in ROWS)
      and changes[-1]["what"] == "rules" and any(a.startswith("the site's access rules (2 networks") for a in added),
      (ROWS, added))
check("negative: a row for a VLAN that is here under another name, and one for a VLAN no plan has, are listed and "
      "left out", "under the same name" in why.get("the access rules of 30", "")
      and "under the same name" in why.get("the access rules of 99", ""), listed)
# the host's VLAN (VLAN 1 holds 10.0.0.2) denied SSH by a carried row: what every change of the table refuses
CUT = copy.deepcopy(OLD)
CUT["rules"] = [{"net": "1", "dns": "allow", "web": "allow"}, {"net": "20", "dns": "allow"}]
cut_changes, cut_added, cut_listed = plan_changes(V, CUT, copy.deepcopy(HERE), READ, ORG)
check("negative: rows that would leave the host's VLAN without SSH are not carried, none of them, and the list "
      "says why and where to set them",
      not any(c["what"] == "rules" for c in cut_changes) and not any("access rules" in a for a in cut_added)
      and "without ssh" in dict(cut_listed).get("the site's access rules", "")
      and "Networks tab" in dict(cut_listed)["the site's access rules"]
      and "--force" not in dict(cut_listed)["the site's access rules"], cut_listed)
NONE = copy.deepcopy(OLD)
NONE["rules"], NONE["rules_kept"] = [], False
check("negative: an old site that kept no rows carries none: this site's own defaults stand",
      not any(c["what"] == "rules" for c in plan_changes(V, NONE, copy.deepcopy(HERE), READ, ORG)[0]))

# a second run, on the plan as the first left it
AFTER = copy.deepcopy(HERE)
AFTER["block"] = 7
AFTER["vlans"].append(by[("vlan", "20")]["fields"])
AFTER["vlans"].append({"id": 1, "location": "", "name": "lan", "purpose": "the house", "access": "full", "notes": ""})
AFTER["networks"] = []
for name in ("lan", "iot"):
    sub = {k: x for k, x in by[("subnet", name)]["fields"].items() if k != "netboot"}
    sub["ranges"] = [c["fields"] for c in changes if c["what"] == "range" and c["subnet"] == name]
    sub["addresses"] = [c["fields"] for c in changes if c["what"] == "address" and c["subnet"] == name]
    AFTER["subnets"].append(sub)
AFTER["site_options"] = by[("options", "hq")]["fields"]
AFTER["rules"], AFTER["rules_kept"] = ROWS, True
changes2, added2, listed2 = plan_changes(V, OLD, AFTER, {"sites": [{"name": "hq", "created": "x", "block": 7}]},
                                         ORG + [{"site": "hq", "name": "iot", "cidr": "10.7.20.0/24",
                                                 "kind": "dhcp", "allow_overlap": ""}])
check("positive: a second run adds nothing, and says nothing of the rules it finds as it left them",
      changes2 == [] and added2 == [] and "the site's access rules" not in dict(listed2), (changes2, added2, listed2))
MINE = copy.deepcopy(AFTER)
MINE["rules"] = [{"net": "20", "dns": "allow"}]
mine = plan_changes(V, OLD, MINE, {"sites": [{"name": "hq", "created": "x", "block": 7}]}, ORG)
check("negative: a site that keeps other rows of its own keeps them, and the list says so",
      not any(c["what"] == "rules" for c in mine[0]) and "left as they are" in dict(mine[2]).get(
          "the site's access rules", ""), mine[2])
check("a second run lists what the first left", {w for w, _ in listed2} >= {"address 10.0.0.151 of lan",
                                                                           "subnet ghost (10.7.40.0/24)"}, listed2)

OTHER = copy.deepcopy(AFTER)
OTHER["block"] = 9
OTHER["site_options"] = {"options": [{"name": "domain-name-servers", "data": "10.0.0.9"}], "option_defs": [],
                         "client_classes": []}
OTHER["subnets"][1]["cidr"] = "10.7.21.0/24"
OTHER["domain_options"] = None
changes3, added3, listed3 = plan_changes(V, dict(OLD, domain_options=OLD["site_options"]), OTHER, READ, ORG)
why3 = dict(listed3)
check("negative: the site's number, when this site has another, is listed and left",
      "it is 9 here (it was 7)" in why3.get("the site's number", "") and not any(c["what"] == "block" for c in changes3))
check("negative: an option set that holds other options here is listed and left",
      "holds other options" in why3.get("the site's DHCP options", ""), listed3)
check("negative: a subnet whose name is here as another network is listed, with what is below it",
      "iot (10.7.21.0/24) is here" in why3.get("subnet iot (10.7.20.0/24)", ""), listed3)
check("negative: the domain's options, before the domain has its set, are listed with what to do",
      "not in the domain yet" in why3.get("the domain's DHCP options", "")
      and not any(c["what"] == "options" for c in changes3), listed3)

changes4, added4, listed4 = plan_changes(V, {"site": "lan", "block": None, "vlans": [], "subnets": []}, HERE, READ,
                                         ORG)
check("a source with an empty plan adds nothing", changes4 == [] and added4 == [] and listed4 == [])

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
