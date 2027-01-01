"""The `samba` suite, the publisher (manual 1.4.1.15.2): fabric's records written into AD's zone by the DC itself,
on a real DC from fabric's image with fabric's BIND answering that zone through DLZ. Proves: every record type
answers through BIND at once, with no restart; a second run writes nothing; a change and a removal; records at the
domain's own name beside the DC's, which stay; a name AD holds and a joined machine's own name refused with the
rest published; a malformed record changing nothing; AD's own records untouched throughout; what the status and
holders operations say.
    sudo python3 tests/samba/publish_zone.py          (FABRIC_TEST_KEEP=1 leaves the containers for a look)
"""
import os
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[0:0] = [os.path.join(REPO, "src"), os.path.dirname(os.path.abspath(__file__)),
                 os.path.join(REPO, "tests", "common")]
import test_run as testrun  # noqa: E402
from fabriclib.common.errors import ValidationError  # noqa: E402
from fabriclib.dns.ad_zone.zone_request import zone_request  # noqa: E402
from start_bind import start_bind  # noqa: E402
from start_dc import start_dc  # noqa: E402

W = os.path.join(os.environ.get("FABRIC_TEST_OUT", "/tmp/fabric-tests"), "samba-publish-zone")
NET, SUBNET, IP = testrun.name("pubzone_net"), f"{testrun.PREFIX}.36.0/24", f"{testrun.PREFIX}.36.10"
DC, BIND = testrun.name("pubzone-dc"), testrun.name("pubzone-bind")       # per run (manual 3.1.2.6)
ZONE = "ad.test.lan.j-j.family"
N = f"{testrun.PREFIX}.36"
PASS = FAIL = 0


def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"PASS {name}", flush=True)
    else:
        FAIL += 1
        print(f"FAIL {name} {str(detail)[:600]}", flush=True)


def cleanup():
    testrun.remove("container", BIND, DC)     # this run's only
    testrun.remove("network", NET)


def dig(kind, name):
    """What BIND answers for a name of the zone, as sorted lines."""
    fqdn = ZONE if name == "@" else f"{name}.{ZONE}"
    res = subprocess.run(["docker", "exec", DC, "dig", "+short", "@127.0.0.1", kind, fqdn], capture_output=True,
                         text=True)
    return sorted(res.stdout.split("\n")[:-1])


def publish(records):
    return zone_request({"op": "publish", "records": records}, DC)


def in_dc(code):
    """Run Python inside the DC as root, on its own database."""
    return subprocess.run(["docker", "exec", "-i", "-e", "PYTHONDONTWRITEBYTECODE=1", DC, "python3", "-c",
                           "import sys; sys.path.insert(0, '/fabric')\n" + code], capture_output=True, text=True)


cleanup()
try:
    dc = start_dc(os.path.join(W, "dc"), DC, NET, SUBNET, IP)
    start_bind(dc["v"], dc["env"], DC, BIND)
    own = {kind: dig(kind, "@") for kind in ("A", "NS", "SOA")}
    ldap = dig("SRV", "_ldap._tcp")
    check("before a publish the zone holds AD's own records", own["A"] == [IP] and own["NS"] and ldap, (own, ldap))

    # ---- a first publish: every type, answered through BIND at once
    FIRST = {"web": [["A", f"{N}.20"], ["AAAA", "fd00:36::20"]], "www": [["CNAME", f"web.{ZONE}"]],
             "mail": [["MX", f"10 web.{ZONE}"]], "note": [["TXT", "v=spf1 -all; a  b"]],
             "_minecraft._tcp": [["SRV", f"0 5 25565 web.{ZONE}"]],
             "sub": [["NS", f"ns.sub.{ZONE}"]], "ns.sub": [["A", f"{N}.21"]],
             "@": [["MX", f"10 web.{ZONE}"], ["TXT", "v=spf1 mx -all"]]}
    r = publish(FIRST)
    check("a first publish adds every name; the domain's own name is changed, not added",
          r["added"] == sorted(n for n in FIRST if n != "@") and r["changed"] == ["@"] and not r["removed"]
          and not r["clashes"], r)
    check("an address, of both families, answers through BIND with no restart",
          dig("A", "web") == [f"{N}.20"] and dig("AAAA", "web") == ["fd00:36::20"],
          (dig("A", "web"), dig("AAAA", "web")))
    check("an alias answers", f"web.{ZONE}." in dig("CNAME", "www"), dig("CNAME", "www"))
    check("a mail exchanger answers", dig("MX", "mail") == [f"10 web.{ZONE}."], dig("MX", "mail"))
    check("a text record answers whole, its semicolon and spaces kept",
          dig("TXT", "note") == ['"v=spf1 -all; a  b"'], dig("TXT", "note"))
    check("a service record beside AD's own answers",
          dig("SRV", "_minecraft._tcp") == [f"0 5 25565 web.{ZONE}."], dig("SRV", "_minecraft._tcp"))
    refer = subprocess.run(["docker", "exec", DC, "dig", "+norec", "+noall", "+authority", "+additional",
                            "@127.0.0.1", "A", f"host.sub.{ZONE}"], capture_output=True, text=True).stdout.split("\n")
    check("a delegation is answered as one: a name below it is referred to its server, with the glue",
          any(line.split()[3:] == ["NS", f"ns.sub.{ZONE}."] and line.startswith(f"sub.{ZONE}.") for line in refer
              if line) and any(line.split()[3:] == ["A", f"{N}.21"] for line in refer if line), refer)
    check("records at the domain's own name answer", dig("MX", "@") == [f"10 web.{ZONE}."]
          and dig("TXT", "@") == ['"v=spf1 mx -all"'], (dig("MX", "@"), dig("TXT", "@")))
    check("negative: the DC's own records at the domain's name are as they were",
          {kind: dig(kind, "@") for kind in ("A", "NS", "SOA")} == own and dig("SRV", "_ldap._tcp") == ldap)

    # ---- idempotent
    r = publish(FIRST)
    check("a second publish of the same records writes nothing",
          not r["added"] and not r["changed"] and not r["removed"] and r["same"] == len(FIRST), r)

    # ---- a change, a removal
    SECOND = {**FIRST, "web": [["A", f"{N}.22"]], "@": [["TXT", "v=spf1 mx -all"]]}
    del SECOND["note"], SECOND["www"]
    r = publish(SECOND)
    check("a changed record, a record taken from a name, and removed names are each done",
          r["changed"] == ["@", "web"] and r["removed"] == ["note", "www"] and not r["added"], r)
    check("the change answers, the removed type and names do not",
          dig("A", "web") == [f"{N}.22"] and dig("AAAA", "web") == [] and dig("TXT", "note") == []
          and dig("CNAME", "www") == [] and dig("MX", "@") == [] and dig("TXT", "@") == ['"v=spf1 mx -all"'],
          (dig("A", "web"), dig("AAAA", "web"), dig("TXT", "note"), dig("CNAME", "www"), dig("MX", "@")))
    check("negative: the DC's records at the domain's name survive a change there",
          {kind: dig(kind, "@") for kind in ("A", "NS", "SOA")} == own)

    # ---- clashes: skipped and named, the rest published
    made = in_dc("from open_samdb import open_samdb\nfrom dns_record import pack_record\n"
                 "from write_zone_node import write_zone_node\n"
                 "samdb, lp = open_samdb('/data/etc/smb.conf')\n"
                 "samdb.add({'dn': 'CN=PC7,OU=machines,' + str(samdb.domain_dn()), 'objectClass': 'computer',\n"
                 "           'sAMAccountName': 'PC7$', 'userAccountControl': '4096'})\n"
                 f"write_zone_node(samdb, lp.get('realm').lower(), 'pc7', [pack_record('A', '{N}.77')])\n")
    check("a joined machine with its own name in the zone is there to clash with", made.returncode == 0, made.stderr)
    r = publish({**SECOND, "pc7": [["A", f"{N}.30"]], "dc-0001": [["A", f"{N}.31"]], "ok": [["A", f"{N}.32"]],
                 "_ldap._tcp": [["SRV", f"0 5 389 web.{ZONE}"]], "@": [["TXT", "v=spf1 mx -all"], ["A", f"{N}.33"]]})
    check("negative: a joined machine's name is refused, saying whose it is",
          r["clashes"].get("pc7") == "`pc7` is a joined machine's own name", r)
    check("negative: the DC's name and a service record AD holds are refused",
          "AD already holds" in r["clashes"].get("dc-0001", "") and "AD already holds" in
          r["clashes"].get("_ldap._tcp", ""), r)
    check("negative: an address at the domain's own name is refused, saying it is the DC's",
          "keeps its A record as the DC's" in r["clashes"].get("@", ""), r)
    check("and the rest is published all the same", r["added"] == ["ok"] and dig("A", "ok") == [f"{N}.32"], r)
    check("negative: nothing of a clash was written",
          dig("A", "pc7") == [f"{N}.77"] and dig("A", "dc-0001") == [IP] and dig("SRV", "_ldap._tcp") == ldap
          and dig("A", "@") == own["A"], (dig("A", "pc7"), dig("A", "dc-0001"), dig("A", "@")))

    # ---- a malformed record: refused before anything is written
    before = zone_request({"op": "status"}, DC)
    try:
        publish({**SECOND, "bad": [["A", "not-an-address"]], "new": [["A", f"{N}.40"]]})
        why = ""
    except ValidationError as e:
        why = str(e)
    check("negative: a record that is no address is refused, naming it", "not-an-address" in why, why)
    check("negative: and nothing was written, the other new name neither",
          zone_request({"op": "status"}, DC) == before and dig("A", "new") == [], dig("A", "new"))
    try:
        publish({"x": [["PTR", "web"]]})
        why = ""
    except ValidationError as e:
        why = str(e)
    check("negative: a record type the publisher does not write is refused", "does not write PTR" in why, why)
    try:
        zone_request({"op": "nonsense"}, DC)
        why = ""
    except ValidationError as e:
        why = str(e)
    check("negative: an unknown operation is refused", "unknown operation" in why, why)

    # ---- what the other operations say
    status = zone_request({"op": "status"}, DC)["records"]
    check("status lists each name the publisher wrote with what the zone holds for it",
          status.get("web") == [["A", f"{N}.22"]] and "pc7" not in status and "dc-0001" not in status
          and ["TXT", "v=spf1 mx -all"] in status.get("@", []), status)
    holders = zone_request({"op": "holders"}, DC)
    check("holders names the joined machines and AD's other names, never the publisher's",
          holders["machines"] == ["pc7"] and "dc-0001" in holders["ad"] and "_ldap._tcp" in holders["ad"]
          and "web" not in holders["ad"], holders)

    # ---- everything taken out
    r = publish({})
    check("with no record wanted, all the publisher wrote is removed and the domain's name is the DC's alone",
          set(r["removed"]) == {"web", "mail", "_minecraft._tcp", "sub", "ns.sub", "ok"} and r["changed"] == ["@"]
          and dig("A", "web") == [] and dig("TXT", "@") == []
          and {kind: dig(kind, "@") for kind in ("A", "NS", "SOA")} == own, r)
    check("negative: a machine's name and AD's records are still there",
          dig("A", "pc7") == [f"{N}.77"] and dig("SRV", "_ldap._tcp") == ldap)
    check("the list is empty again", zone_request({"op": "status"}, DC)["records"] == {})
    try:
        zone_request({"op": "status"}, testrun.name("pubzone-none"))
        why = ""
    except ValidationError as e:
        why = str(e)
    check("negative: with no DC running the request says so", "not running" in why, why)
finally:
    if not os.environ.get("FABRIC_TEST_KEEP"):
        cleanup()

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
