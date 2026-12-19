#!/usr/bin/env python3
"""Linked zones' rules (manual 1.4.1.14, decision 2.1.4.19): a link as given made whole (`read_link`, `linked_zones`); what
it may not collide with (`link_refused`, `server_refused`, `links_need_filter`, `check_links`); the zone that hands it
out (`closest_zone`, `link_delegations`) and the list as shown (`list_links`). Pure logic; no container (the zones
suite asks real servers).

    python3 tests/dns/links/link_rules_test.py
"""
import ipaddress
import os
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, os.path.join(REPO, "src"))
import fabriclib.dns.links.list_links as list_module  # noqa: E402
from fabriclib.common.errors import ValidationError  # noqa: E402
from fabriclib.dns.constants import ZONE_RE  # noqa: E402
from fabriclib.dns.links.check_links import check_links  # noqa: E402
from fabriclib.dns.links.link_delegations import link_delegations  # noqa: E402
from fabriclib.dns.links.link_for_name import link_for_name  # noqa: E402
from fabriclib.dns.links.link_refused import link_refused  # noqa: E402
from fabriclib.dns.links.linked_zones import linked_zones  # noqa: E402
from fabriclib.dns.links.links_need_filter import links_need_filter  # noqa: E402
from fabriclib.dns.links.read_link import read_link  # noqa: E402
from fabriclib.dns.links.served_zones import served_zones  # noqa: E402
from fabriclib.dns.links.server_refused import server_refused  # noqa: E402

FAILED = 0


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {detail}"))


def why(fn, *args, **kw):
    try:
        return f"not refused: {fn(*args, **kw)}"
    except ValidationError as e:
        return str(e)


# ---- one link as given
check("positive: capitals, a trailing dot and text addresses read; port 53 unless given",
      read_link("Lab.Home.LAN.", "192.168.1.9, 192.168.1.10") ==
      {"zone": "lab.home.lan", "addresses": ["192.168.1.9", "192.168.1.10"], "port": 53})
check("positive: a list of addresses and a port as text", read_link("lab.home.lan", ["192.168.1.9"], "5353")["port"] == 5353)
check("positive: home.arpa names and reverse zones of both families",
      [read_link(z, "192.168.1.9")["zone"] for z in ("lab.home.arpa", "1.168.192.in-addr.arpa", "8.b.d.0.ip6.arpa")]
      == ["lab.home.arpa", "1.168.192.in-addr.arpa", "8.b.d.0.ip6.arpa"])
for zone, addresses, port, word in (
        ("", "192.168.1.9", 53, "not a DNS name"), ("lab", "192.168.1.9", 53, "two labels"),
        ("a_b.lan", "192.168.1.9", 53, "two labels"), ("in-addr.arpa", "192.168.1.9", 53, "reverse zone of a network"),
        ("e164.arpa", "192.168.1.9", 53, "reverse zone of a network"), ("lab.lan", "", 53, "got 0"),
        ("lab.lan", None, 53, "got 0"), ("lab.lan", "1.1.1.1 2.2.2.2 3.3.3.3", 53, "got 3"),
        ("lab.lan", "1.1.1.1 1.1.1.1", 53, "twice"), ("lab.lan", "::1", 53, "not an IPv4"),
        ("lab.lan", "1.1.1.1", 0, "between 1 and 65535"), ("lab.lan", "1.1.1.1", "x", "between 1 and 65535"),
        ("lab.lan", "1.1.1.1", "-1", "between 1 and 65535"), ("lab.lan", "1.1.1.1", "٥٣", "between 1 and 65535")):
    check(f"negative: {zone!r} at {addresses!r} port {port!r}: {word}", word in why(read_link, zone, addresses, port),
          why(read_link, zone, addresses, port))
# what BIND does not load, though it looks like a name: the resolver would not start again (BIND 9.20, named-checkconf)
LONG = ".".join(["a" * 60] * 3 + ["b" * 57])                                                          # 240 characters
check("positive: the longest name the DNS filter's rules zone takes (240 characters)",
      len(LONG) == 240 and read_link(LONG, "1.1.1.1")["zone"] == LONG)
for zone, word in ((LONG + "b", "longer than 240"), ("fabric.rpz", "DNS filter's own"), ("owner.rpz", "DNS filter's own"),
                   ("split-rest.rpz", "DNS filter's own"), ("lab.home.lan\n.", "two labels"),
                   ("1.168.192.in-addr.arpa\n.", "two labels")):
    check(f"negative: {zone[:30]!r}: {word}", word in why(read_link, zone, "1.1.1.1"), why(read_link, zone, "1.1.1.1"))
check("negative: a port of 5000 digits is refused, not an error", "between 1 and 65535" in
      why(read_link, "lab.lan", "1.1.1.1", "9" * 5000))
check("negative: a zone's name ends at its end: a line break after it is none of it", not ZONE_RE.match("home.lan\n"))
check("positive: no links: none, whatever the key holds that means none",
      linked_zones({}) == linked_zones({"linked_zones": None}) == linked_zones({"linked_zones": []}) == [])
for value, word in (("lab.lan", "must be a list"), (["lab.lan"], "must be a list"), ([{"addresses": ["1.1.1.1"]}], "not a DNS"),
                    ([{"zone": "a.lan", "addresses": ["1.1.1.1"]}, {"zone": "A.lan.", "addresses": ["1.1.1.2"]}], "twice")):
    check(f"negative: linked_zones {value}: {word}", word in why(linked_zones, {"linked_zones": value}))
L = {"linked_zones": [{"zone": "lab.home.lan", "addresses": ["1.1.1.1"]}]}
check("a name at or under a link is the link's, another is not",
      [link_for_name(L, n) for n in ("lab.home.lan", "WWW.lab.home.lan.", "home.lan", "xlab.home.lan", "")]
      == ["lab.home.lan", "lab.home.lan", "", "", ""])
check("...malformed settings hold no link", link_for_name({"linked_zones": ["x", {"zone": None}]}, "x") == ""
      and link_for_name({"linked_zones": "lab.home.lan"}, "lab.home.lan") == "")

# ---- what it may collide with
tmp = tempfile.mkdtemp()
FED = os.path.join(tmp, "federation.yaml")
with open(FED, "w") as f:
    f.write("sites: {nyc: {domain: nyc.home.lan}}\nupstream: {domain: hq.example.org}\n")
NOFED = os.path.join(tmp, "none.yaml")
V = {"domain": "home.lan", "org_domain": "org.lan", "ad_domain": "ad.home.lan", "host_ip": "192.168.1.5",
     "fabric_subnet": "10.255.0.0/24", "other_apps_subnet": "10.254.0.0/24", "dns_filter": "bind",
     "dns": {"dynamic_zone_var": {"zone_authority": True, "A": [{"name": "nas.lab", "ip": "192.168.1.8"}],
                                  "splits": [{"subnets": ["192.168.1.0/24"], "TXT": [{"name": "t.cut", "text": "x"}]}]},
             "iot.lan": {"networks": ["192.168.20.0/24"], "zone_authority": True},
             "1.168.192.in-addr.arpa": {}}}
S = served_zones(V, FED)
check("the zones this fabric answers, each said as what it is",
      {z: S[z]["kind"] for z in S} == {"home.lan": "own", "dhcp.home.lan": "live", "ad.home.lan": "live", "iot.lan": "own",
                                       "1.168.192.in-addr.arpa": "own", "nyc.home.lan": "site", "hq.example.org": "site",
                                       "org.lan": "site"}, S)
for zone, word in (("home.lan", "own domain"), ("dhcp.home.lan", "DHCP registers"), ("a.dhcp.home.lan", "under dhcp.home.lan"),
                   ("ad.home.lan", "Windows domain"), ("dc.ad.home.lan", "under ad.home.lan"), ("iot.lan", "a zone of this"),
                   ("nyc.home.lan", "another site's zone"), ("hq.example.org", "another site's zone"),
                   ("example.org", "above hq.example.org"), ("168.192.in-addr.arpa", "above 1.168.192.in-addr.arpa"),
                   ("0-25.1.168.192.in-addr.arpa", "under 1.168.192.in-addr.arpa"), ("org.lan", "organisation's domain"),
                   ("lab.home.lan", "nas.lab.home.lan (A)"), ("cut.home.lan", "t.cut.home.lan (TXT)"),
                   ("ns.home.lan", "ns.home.lan (A)"), ("x.iot.lan", "answers some networks only")):
    got = link_refused(V, zone, served=S)
    check(f"negative: {zone} is refused: {word}", word in got, got)
for zone in ("other.home.lan", "lab.test", "lab.nyc.home.lan", "2.168.192.in-addr.arpa", "lab.org.lan"):
    check(f"positive: {zone} may be linked", link_refused(V, zone, served=S) == "", link_refused(V, zone, served=S))
check("negative: the same zone, one under and one above another link",
      "already linked" in link_refused(V, "a.test", ["a.test"], served=S)
      and "under a.test" in link_refused(V, "b.a.test", ["a.test"], served=S)
      and "above b.a.test" in link_refused(V, "a.test", ["b.a.test"], served=S))
check("a public name with no zone of fabric's above it: refused unless hidden on purpose; one under a zone here is not",
      "Hide the public name" in link_refused(V, "shop.example.com", hide_public=False, served=S)
      and link_refused(V, "shop.example.com", served=S) == ""
      and link_refused(V, "lab.hq.example.org", hide_public=False, served=S) == ""
      and link_refused(V, "2.168.192.in-addr.arpa", hide_public=False, served=S) == "")
check("a reverse zone fabric generates now: refused when the link is made, as is one above or under it",
      all("generates" in link_refused(V, z, generated=["9.168.192.in-addr.arpa"], served=S)
          for z in ("9.168.192.in-addr.arpa", "1.9.168.192.in-addr.arpa")))
HERE = {"eth0": [ipaddress.ip_interface("192.168.1.5/24"), ipaddress.ip_interface("172.16.4.2/24")]}
for address, word in (("127.0.0.1", "loopback"), ("224.0.0.5", "multicast"), ("0.0.0.0", "not a server's"),
                      ("255.255.255.255", "not a server's"), ("192.168.1.5", "this host's own"),
                      ("172.16.4.2", "this host's own"), ("10.255.0.30", "fabric_subnet"), ("10.254.0.4", "other_apps")):
    check(f"negative: the server {address} is refused: {word}", word in server_refused(V, address, HERE),
          server_refused(V, address, HERE))
check("positive: another host of the LAN may be the server", server_refused(V, "192.168.1.9", HERE) == "")
check("the filter off: a link is refused, and none is not",
      "needs the DNS filter on" in why(links_need_filter, {**L, "dns_filter": "none"})
      and "lab.home.lan" in why(links_need_filter, L, "none") and links_need_filter(L) is None
      and links_need_filter({"dns_filter": "none"}) is None)

# ---- the settings checked at a render, and what each zone hands out
links = [{"zone": "Other.home.lan", "addresses": "192.168.1.9"}, {"zone": "a.b.iot.test", "addresses": ["192.168.1.9"]},
         {"zone": "lab.nyc.home.lan", "addresses": ["192.168.1.9"]}, {"zone": "p.home.lan", "addresses": ["192.168.1.9"],
                                                                      "port": 5353},
         {"zone": "shop.example.com", "addresses": ["192.168.1.9"]}]
v = {**V, "linked_zones": links, "dns": {**V["dns"], "iot.test": {}}}
check_links(v, FED)
# covers: setting:linked_zones +
check("positive: a vars file's links checked and normalised in place (a public name there is said by the file itself)",
      v["linked_zones"][0] == {"zone": "other.home.lan", "addresses": ["192.168.1.9"], "port": 53} and len(v["linked_zones"]) == 5)
got = link_delegations(v, FED)
check("each link handed out by the closest zone here above it, its label inside that zone; not one under another site's "
      "zone, on another port, or with no zone above", got ==
      {"home.lan": [{"zone": "other.home.lan", "label": "other", "addresses": ["192.168.1.9"]}],
       "iot.test": [{"zone": "a.b.iot.test", "label": "a.b", "addresses": ["192.168.1.9"]}]}, got)
for entry, word in (({"zone": "home.lan", "addresses": ["192.168.1.9"]}, "home.lan is refused: it is the site's own"),
                    ({"zone": "z.test", "addresses": ["10.255.0.30"]}, "10.255.0.30 is refused"),
                    ({"zone": "z.test"}, "give the address")):
    # covers: setting:linked_zones -
    check(f"negative: a vars file with {entry}: {word}", word in why(check_links, {**V, "linked_zones": [entry]}, FED),
          why(check_links, {**V, "linked_zones": [entry]}, FED))
check("no link: nothing asked, an empty list left, nothing handed out", check_links({"domain": "home.lan"}, FED) is None
      and link_delegations({"linked_zones": []}, FED) == {})
list_module.served_zones.__defaults__ = (NOFED,)
rows = {r["zone"]: (r["parent"], r["note"]) for r in list_module.list_links({**v, "ad_domain": None})}
check("the list says the zone that hands each out, or why only this fabric's clients resolve it",
      rows["other.home.lan"] == ("home.lan", "") and rows["p.home.lan"][0] == "" and "port 53 only" in rows["p.home.lan"][1]
      and rows["shop.example.com"][0] == "" and "no zone of this fabric" in rows["shop.example.com"][1], rows)

for name in os.listdir(tmp):
    os.remove(os.path.join(tmp, name))
os.rmdir(tmp)
print(f"\n{'all passed' if not FAILED else f'{FAILED} failed'}")
sys.exit(1 if FAILED else 0)
