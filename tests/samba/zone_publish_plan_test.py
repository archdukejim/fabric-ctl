"""The publisher's plan in same-domain mode (manual 1.4.1.15.2), pure: what a publish adds, changes, removes and
leaves alone, given what AD's zone holds and what the publisher wrote before; each clash, and the list that lets
a run stopped part way be finished.
    python3 tests/samba/zone_publish_plan_test.py"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[0:0] = [os.path.join(HERE, "..", "..", "src", "containers", "samba")]
from zone_publish_plan import zone_publish_plan  # noqa: E402

PASS = FAIL = 0


def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"PASS {name}")
    else:
        FAIL += 1
        print(f"FAIL {name} {str(detail)[:600]}")


A, B = ("A", "192.168.7.10"), ("A", "192.168.7.11")
# AD's zone on a new domain: the domain itself, the DC, its service records
AD = {"@": [("A", "192.168.7.53"), ("NS", "dc1.lan.test.")], "dc1": [("A", "192.168.7.53")],
      "_ldap._tcp": [("SRV", "0 100 389 dc1.lan.test.")], "_msdcs": [("NS", "dc1.lan.test.")],
      "DomainDnsZones": [("A", "192.168.7.53")]}

# ---- a first publish
p = zone_publish_plan({"ca": [A], "sso": [("CNAME", "ca")], "ns": [A]}, AD, [])
check("a first publish adds every wanted name and touches none of AD's",
      p["add"] == {"ca": [A], "ns": [A], "sso": [("CNAME", "ca")]} and not p["change"] and not p["remove"]
      and not p["clash"] and not p["same"], p)
check("the list written first and last names what it adds", p["claim"] == p["final"] == ["ca", "ns", "sso"], p)

# ---- a second publish of the same records
held = dict(AD, ca=[A], sso=[("CNAME", "ca")], ns=[A])
p = zone_publish_plan({"ca": [A], "sso": [("CNAME", "ca")], "ns": [A]}, held, ["ca", "ns", "sso"])
check("idempotent: a second run with the same records writes nothing",
      not p["add"] and not p["change"] and not p["remove"] and p["same"] == ["ca", "ns", "sso"], p)

# ---- a change, a removal, a name left alone
p = zone_publish_plan({"ca": [B], "ns": [A], "mail": [("MX", "10 ca"), ("TXT", "v=spf1 -all")]}, held,
                      ["ca", "ns", "sso"])
check("a record that differs is changed, whole", p["change"] == {"ca": [B]}, p)
check("a name with several records is added with all of them, in a steady order",
      p["add"] == {"mail": [("MX", "10 ca"), ("TXT", "v=spf1 -all")]}, p)
check("a name the publisher wrote and fabric no longer wants is removed", p["remove"] == ["sso"], p)
check("the list first holds old and new names, last only what is wanted",
      p["claim"] == ["ca", "mail", "ns", "sso"] and p["final"] == ["ca", "mail", "ns"], p)
check("negative: AD's names and the DC's are in no part of the plan",
      not any(n in part for n in ("dc1", "_ldap._tcp", "_msdcs", "domaindnszones")
              for part in (p["add"], p["change"], p["remove"], p["same"], p["clash"])), p)

# ---- records of one name are a set
p = zone_publish_plan({"web": [B, A]}, dict(AD, web=[A, B]), ["web"])
check("the same records in another order are the same", p["same"] == ["web"] and not p["change"], p)
p = zone_publish_plan({"web": [A]}, dict(AD, web=[A, B]), ["web"])
check("a record taken from a name that keeps another is a change to what is left", p["change"] == {"web": [A]}, p)
p = zone_publish_plan({"Web.": [("a", "192.168.7.10")]}, dict(AD, WEB=[A]), ["web"])
check("names and types are compared without case, and without a dot at the end", p["same"] == ["web"], p)
p = zone_publish_plan({"web": [A], "WEB": [B]}, AD, [])
check("two spellings of one name are one name with both records", p["add"] == {"web": [A, B]}, p)

# ---- clashes: nothing of them is written
p = zone_publish_plan({"pc7": [A], "ca": [A]}, dict(AD, pc7=[B]), [], machines=["PC7"])
check("negative: a joined machine's own name is refused, naming it, and the rest is published",
      p["clash"] == {"pc7": "`pc7` is a joined machine's own name"} and p["add"] == {"ca": [A]}
      and p["final"] == ["ca"] and "pc7" not in p["claim"], p)
p = zone_publish_plan({"dc1": [A]}, AD, [])
check("negative: a name AD holds that is no machine's (the DC's) is refused",
      p["clash"] == {"dc1": "`dc1` is a name AD already holds"} and not p["add"] and not p["change"], p)
for own in ("_msdcs", "_sites", "_tcp", "_udp", "DomainDnsZones", "ForestDnsZones", "gc._msdcs",
            "x._sites", "a.DomainDnsZones"):
    p = zone_publish_plan({own: [A]}, {}, [])
    check(f"negative: {own} is AD's own even where the zone holds nothing there",
          list(p["clash"].values()) == [f"`{own.lower()}` is a name AD itself keeps"] and not p["add"]
          and not p["claim"], p)
p = zone_publish_plan({"_minecraft._tcp": [("SRV", "0 5 25565 game")]}, AD, [])
check("a service record of fabric's beside AD's own is added", list(p["add"]) == ["_minecraft._tcp"], p)
p = zone_publish_plan({"_ldap._tcp": [("SRV", "0 5 389 other")]}, AD, [])
check("negative: a service record AD holds is refused", list(p["clash"]) == ["_ldap._tcp"] and not p["change"], p)
p = zone_publish_plan({}, AD, ["@", "dc1x", "_msdcs"])
check("negative: a list that names AD's own (written by hand) removes nothing of AD's",
      p["remove"] == [] and not p["change"], p)

# ---- the domain's own name: the DC's records stay, fabric's stand beside them (2.1.4.NEW-apex-records)
MX, SPF, DCS = ("MX", "10 mail"), ("TXT", "v=spf1 -all"), sorted(AD["@"])
p = zone_publish_plan({"@": [MX, SPF]}, AD, [])
check("a mail exchanger and a text record at the domain itself are written beside the DC's records",
      p["change"] == {"@": sorted(DCS + [MX, SPF])} and not p["clash"] and not p["add"]
      and p["claim"] == p["final"] == ["@"], p)
held = dict(AD, **{"@": DCS + [MX, SPF]})
p = zone_publish_plan({"@": [MX, SPF]}, held, ["@"])
check("idempotent: a second run leaves the domain's name as it is", p["same"] == ["@"] and not p["change"], p)
p = zone_publish_plan({"@": [SPF]}, held, ["@"])
check("one of fabric's records taken away there: the rest and the DC's stay",
      p["change"] == {"@": sorted(DCS + [SPF])} and p["remove"] == [], p)
p = zone_publish_plan({}, held, ["@"])
check("all of fabric's records taken away there: the DC's alone stay, the name never removed, off the list",
      p["change"] == {"@": DCS} and p["remove"] == [] and p["final"] == [] and p["claim"] == ["@"], p)
p = zone_publish_plan({"@": [A, MX]}, AD, [])
check("negative: an address at the domain itself is refused, saying whose it is; the other record is published",
      p["clash"] == {"@": "`@` (the domain itself) keeps its A record as the DC's"}
      and p["change"] == {"@": sorted(DCS + [MX])} and p["final"] == ["@"], p)
p = zone_publish_plan({"@": [("A", "192.168.7.53")]}, AD, [])
check("the domain's name with the very A record the DC holds (fabric's host runs the DC): no clash, nothing "
      "written, nothing claimed", not p["clash"] and not p["change"] and not p["add"] and p["final"] == []
      and p["claim"] == [], p)
p = zone_publish_plan({"@": [("A", "192.168.7.53"), MX]}, AD, [])
check("...and beside it fabric's own record is added as before", not p["clash"]
      and p["change"] == {"@": sorted(DCS + [MX])} and p["final"] == ["@"], p)
p = zone_publish_plan({"@": [("NS", "x."), ("CNAME", "y"), ("AAAA", "fd00::1")]}, AD, [])
check("negative: name servers, an alias and an IPv6 address there are refused, and nothing is written",
      p["clash"] == {"@": "`@` (the domain itself) keeps its AAAA, CNAME, NS records as the DC's"}
      and not p["change"] and p["final"] == [], p)
p = zone_publish_plan({"@": [SPF]}, dict(AD, **{"@": DCS + [("TXT", "by-hand")]}), [])
check("negative: a record there that fabric did not write is never replaced: refused, the name left as it is",
      p["clash"] == {"@": "`@` (the domain itself) holds records fabric did not write"} and not p["change"]
      and p["final"] == [], p)
p = zone_publish_plan({}, dict(AD, **{"@": DCS + [("TXT", "by-hand")]}), [])
check("negative: with nothing wanted there, a record written by hand is left alone",
      not p["change"] and not p["clash"], p)
p = zone_publish_plan({"@": [MX]}, AD, ["@"])
check("stopped after the list, before the record at the domain's name: written now",
      p["change"] == {"@": sorted(DCS + [MX])} and not p["clash"], p)

# ---- a run stopped part way
p = zone_publish_plan({"ca": [A], "ns": [A]}, dict(AD, ca=[A]), ["ca", "ns"])
check("stopped after the list, before a record: the name is the publisher's, and added now",
      p["add"] == {"ns": [A]} and p["same"] == ["ca"] and not p["clash"], p)
p = zone_publish_plan({"ca": [A]}, dict(AD, ca=[A]), ["ca", "sso"])
check("stopped after a removal, before the last list: nothing left to remove, the list made right",
      p["remove"] == [] and p["final"] == ["ca"] and p["claim"] == ["ca", "sso"], p)
p = zone_publish_plan({}, dict(AD, ca=[A], sso=[A]), ["ca", "sso"])
check("every record taken out of the settings: all the publisher wrote is removed, the list emptied",
      p["remove"] == ["ca", "sso"] and p["final"] == [] and not p["add"], p)
p = zone_publish_plan({"ca": [A]}, dict(AD, ca=[]), ["ca"])
check("a node left with no live record (a tombstone) is added again", p["add"] == {"ca": [A]}, p)

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
