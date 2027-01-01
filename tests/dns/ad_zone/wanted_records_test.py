"""Same-domain mode (manual 1.4.1.15.2), pure: the records the publisher is given are the ones the zone's file
would hold (bind9/data/zone.j2 rendered from the same settings and read back), each name and target made whole;
what is AD's is left out; and the mode itself follows from the two names.
    python3 tests/dns/ad_zone/wanted_records_test.py"""
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path[0:0] = [os.path.join(REPO, "src")]
from fabriclib.common.jinja_env import jinja_env  # noqa: E402
from fabriclib.dns.ad_zone.wanted_records import wanted_records  # noqa: E402
from fabriclib.dns.common.zone_records import zone_records  # noqa: E402
from fabriclib.samba.same_domain import same_domain  # noqa: E402

PASS = FAIL = 0
ZONE = "lan.example.test"


def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"PASS {name}")
    else:
        FAIL += 1
        print(f"FAIL {name} {str(detail)[:900]}")


RECORDS = {"zone_authority": True,
           "A": [{"name": "web", "ip": "192.168.7.20"}, {"name": "web", "ip": "192.168.7.21"},
                 {"name": "Deep.Name", "ip": "192.168.7.22"}],
           "AAAA": [{"name": "web", "ip": "fd00::20"}],
           "CNAME": [{"name": "www", "canonical": "web"}, {"name": "out", "canonical": "host.example.com."},
                     {"name": "top", "canonical": "@"}],
           "MX": [{"name": "@", "priority": 10, "exchange": "web"},
                  {"name": "mail", "priority": 20, "exchange": "mx.example.com."}],
           "TXT": [{"name": "@", "text": "v=spf1 mx -all"}, {"name": "_dmarc", "text": "v=DMARC1; p=none;  x"}],
           "SRV": [{"name": "_minecraft._tcp", "priority": 0, "weight": 5, "port": 25565, "target": "web"}]}
V = {"domain": ZONE, "ad_domain": ZONE, "host_ip": "192.168.7.53", "install_kea": True, "dhcp": {"ddns": True},
     "dns": {"dynamic_zone_var": RECORDS, f"iot.{ZONE}": {"zone_authority": True}, "other.test": {}}}
CONTEXT = {"link_delegations": {ZONE: [{"zone": f"lab.{ZONE}", "label": "lab",
                                         "addresses": ["192.168.9.53", "192.168.9.54"]}]}}

want = wanted_records(V, CONTEXT)

# ---- against the template: every record the zone's file holds, but the zone's own SOA and NS
text = jinja_env(os.path.join(REPO, "templates")).get_template("bind9/data/zone.j2").render(
    {**V, **CONTEXT, "zone_name": ZONE, "zone_records": RECORDS})
in_file = {}
for owner, kind, rdata in zone_records(text, ZONE, {"A", "AAAA", "CNAME", "MX", "SRV", "NS"}):
    name = "@" if owner == ZONE + "." else owner[:-len(ZONE) - 2]
    if (name, kind) == ("@", "NS"):
        continue
    parts = rdata.split()
    if kind in ("CNAME", "NS", "MX", "SRV"):             # the last word is a name: made whole, as BIND reads it
        last = parts[-1]
        parts[-1] = last[:-1].lower() if last.endswith(".") else ZONE if last == "@" else f"{last.lower()}.{ZONE}"
    in_file.setdefault(name, set()).add((kind, " ".join(parts)))
ours = {n: {(k, v) for k, v in rs if k != "TXT"} for n, rs in want.items()}
ours = {n: rs for n, rs in ours.items() if rs}
added = {"iot": {("NS", f"ns.{ZONE}")}}                 # a zone below the domain: a file zone needed no delegation
check("every record of the zone's file is given to the publisher, and nothing else but the delegations of the "
      "zones below the domain", ours == {**in_file, **added},
      {"only in the file": {n: in_file[n] - ours.get(n, set()) for n in in_file if in_file[n] - ours.get(n, set())},
       "only ours": {n: ours[n] - in_file.get(n, set()) for n in ours if ours[n] - in_file.get(n, set())}})
check("a text record is given as the settings hold it, its semicolon and spaces kept",
      want["_dmarc"] == [["TXT", "v=DMARC1; p=none;  x"]] and ["TXT", "v=spf1 mx -all"] in want["@"], want)

# ---- names and targets
check("a name is relative and lower case; two records of one name are one name",
      want["deep.name"] == [["A", "192.168.7.22"]] and ["A", "192.168.7.21"] in want["web"]
      and ["AAAA", "fd00::20"] in want["web"], want)
check("a target inside the zone, one outside, and the zone itself are each written in full",
      want["www"] == [["CNAME", f"web.{ZONE}"]] and want["out"] == [["CNAME", "host.example.com"]]
      and want["top"] == [["CNAME", ZONE]] and ["MX", f"10 web.{ZONE}"] in want["@"]
      and want["mail"] == [["MX", "20 mx.example.com"]]
      and want["_minecraft._tcp"] == [["SRV", f"0 5 25565 web.{ZONE}"]], want)
check("fabric's name server, DHCP's zone, a linked zone with the glue of both its servers",
      want["ns"] == [["A", "192.168.7.53"]] and want["dhcp"] == [["NS", f"ns.{ZONE}"]]
      and want["lab"] == [["NS", f"ns.lab.{ZONE}"]]
      and want["ns.lab"] == [["A", "192.168.9.53"], ["A", "192.168.9.54"]], want)
check("negative: the zone's own name servers and a zone outside the domain are not given",
      not any(k == "NS" for k, _ in want["@"]) and "other" not in want and "other.test" not in want, want)
full = wanted_records({**V, "dns": {"dynamic_zone_var": {"A": [{"name": f"Full.{ZONE}.", "ip": "10.0.0.1"},
                                                               {"name": f"{ZONE}.", "ip": "10.0.0.2"}]}}})
check("a name written in full is the same name", full.get("full") == [["A", "10.0.0.1"]]
      and ["A", "10.0.0.2"] in full.get("@", []), full)
check("the same record set twice is given once",
      wanted_records({**V, "dns": {"dynamic_zone_var": {"A": [{"name": "a", "ip": "10.0.0.1"}] * 2}}})["a"]
      == [["A", "10.0.0.1"]])
bare = wanted_records({"domain": ZONE, "host_ip": "192.168.7.53", "dns": {}})
check("with no record set and no DHCP, nothing is given", bare == {}, bare)
off = wanted_records({**V, "install_kea": True, "dhcp": {"ddns": False, "ddns_subdomain": "leases"}})
on = wanted_records({**V, "dhcp": {"ddns_subdomain": "leases"}})
check("DHCP's zone follows its settings: its own name, none with its names off",
      "dhcp" not in off and "leases" not in off and on["leases"] == [["NS", f"ns.{ZONE}"]], (off, on))

# ---- the mode follows from the two names
check("same-domain mode: the AD domain is fabric's domain, in any case, with or without a dot",
      same_domain({"domain": "lan.example.test", "ad_domain": "LAN.Example.test."}))
check("negative: apart (a sibling), a parent, and a name missing are not same-domain mode",
      not same_domain({"domain": ZONE, "ad_domain": "ad.example.test"})
      and not same_domain({"domain": ZONE, "ad_domain": "example.test"})
      and not same_domain({"domain": ZONE}) and not same_domain({"ad_domain": ZONE}) and not same_domain({}))

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
