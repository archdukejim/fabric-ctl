#!/usr/bin/env python3
"""What else fabric does with a name in a linked zone (manual 1.4.1.14): no reverse zone generated for one another server
answers, a proxied app's name and a record there refused, the address plan's names there left out of DNS, and the DNS
filter kept on while a zone is linked. Pure logic; no container.

    python3 tests/dns/links/link_collisions_test.py
"""
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, os.path.join(REPO, "src"))
from fabriclib.common.errors import ValidationError  # noqa: E402
from fabriclib.dhcp.dhcp_reverse_zones import dhcp_reverse_zones  # noqa: E402
from fabriclib.dns.links.refuse_linked_name import refuse_linked_name  # noqa: E402
from fabriclib.dns.reverse_zones import reverse_zones  # noqa: E402
from fabriclib.dns_filter.common.filter_zones import filter_zones  # noqa: E402
from fabriclib.ipam.load_address_plan import _add_records  # noqa: E402
from fabriclib.proxy.app_name_refused import app_name_refused  # noqa: E402

FAILED = 0


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {detail}"))


def why(fn, *args):
    try:
        return f"not refused: {fn(*args)}"
    except ValidationError as e:
        return str(e)


V = {"domain": "home.lan", "host_ip": "192.168.1.5", "install_kea": True,
     "dns": {"dynamic_zone_var": {"A": [{"name": "a", "ip": "192.168.1.8"}, {"name": "b", "ip": "192.168.9.8"}]}},
     "dhcp": {"subnets": [{"subnet": f"192.168.{n}.0/24", "pools": [f"192.168.{n}.100 - 192.168.{n}.150"]} for n in (9, 1)]}}
LINKED = {**V, "linked_zones": [{"zone": "9.168.192.in-addr.arpa", "addresses": ["192.168.1.9"], "port": 53},
                                {"zone": "lab.home.lan", "addresses": ["192.168.1.9"], "port": 53}]}
got = reverse_zones(LINKED)
check("a linked reverse zone is never generated; the record's PTR is said to be the linked server's",
      list(reverse_zones(V)["zones"]) == ["1.168.192.in-addr.arpa", "9.168.192.in-addr.arpa"]
      and list(got["zones"]) == ["1.168.192.in-addr.arpa"]
      and [s["name"] for s in got["skipped"]] == ["b.home.lan"] and "linked server's" in got["skipped"][0]["reason"], got)
check("DHCP registers no PTR in a linked reverse zone", "9.168.192.in-addr.arpa" in dhcp_reverse_zones(V)
      and dhcp_reverse_zones(LINKED) == ["1.168.192.in-addr.arpa"], dhcp_reverse_zones(LINKED))
zones = filter_zones(LINKED, {"children": [], "upstream": None})
check("the resolver's zones hold each link once, after fabric's own", zones ==
      ["home.lan", "1.168.192.in-addr.arpa", "9.168.192.in-addr.arpa", "lab.home.lan"], zones)
check("a proxied app may not take a linked name", "linked zone" in app_name_refused("lab", LINKED)
      and app_name_refused("lab", V) == "", app_name_refused("lab", LINKED))
check("a record at or under a link is refused naming it, another is not",
      all("linked zone lab.home.lan" in why(refuse_linked_name, LINKED, "dynamic_zone_var", n) for n in ("lab", "x.lab"))
      and refuse_linked_name(LINKED, "dynamic_zone_var", "@") is None
      and refuse_linked_name(LINKED, "dynamic_zone_var", "collab") is None)
v = {"domain": "home.lan", "dns": {"dynamic_zone_var": {"A": []}}, "linked_zones": LINKED["linked_zones"]}
left = _add_records(v, [{"name": "pc", "ip": "192.168.1.20"}, {"name": "lab", "ip": "192.168.1.21"}])
check("the address plan's name in a linked zone is left out of DNS, said", v["dns"]["dynamic_zone_var"]["A"] ==
      [{"name": "pc", "ip": "192.168.1.20"}] and len(left) == 1 and "lab (192.168.1.21)" in left[0]
      and "lab.home.lan" in left[0], (v, left))

print(f"\n{'all passed' if not FAILED else f'{FAILED} failed'}")
sys.exit(1 if FAILED else 0)
