"""Same-domain mode: the status line of the domain's zone (manual 1.4.1.15.3), without a DC: in sync when the
directory holds every record of the settings as set, out of sync naming what waits, unreachable when the DC does
not answer; the DC's own records at the domain's name and the address plan's extra names never count against it.
    python3 tests/dns/ad_zone/ad_zone_status_test.py"""
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path[0:0] = [os.path.join(REPO, "src")]
from fabriclib.common.errors import ValidationError  # noqa: E402
from fabriclib.dns.ad_zone.ad_zone_status import ad_zone_status  # noqa: E402

PASS = FAIL = 0
ZONE = "lan.example.test"
V = {"domain": ZONE, "ad_domain": ZONE, "host_ip": "192.168.7.53",
     "dns": {"dynamic_zone_var": {"zone_authority": True, "A": [{"name": "web", "ip": "192.168.7.20"}],
                                  "MX": [{"name": "@", "priority": 10, "exchange": "mail"}],
                                  "CNAME": [{"name": "www", "canonical": "web"}]}}}
HELD = {"ns": [["A", "192.168.7.53"]], "web": [["A", "192.168.7.20"]], "www": [["CNAME", f"web.{ZONE}"]],
        "@": [["A", "192.168.7.53"], ["MX", f"10 mail.{ZONE}"], ["NS", f"dc-0001.{ZONE}"]],
        "printer": [["A", "192.168.7.77"]]}
CTX = {"link_delegations": {}}


def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"PASS {name}")
    else:
        FAIL += 1
        print(f"FAIL {name} {str(detail)[:600]}")


def dc(records):
    return lambda req: {"records": records} if req == {"op": "status"} else None


got = ad_zone_status(V, dc(HELD), CTX)
check("in sync: every record of the settings is in the directory as set; the DC's own records at the domain's "
      "name and a name of the address plan's beyond the settings do not count against it",
      got == ("in_sync", "in sync (5 names of fabric's in the directory)"), got)
got = ad_zone_status(V, dc({**HELD, "web": [["A", "192.168.7.21"]], "www": []}), CTX)
check("out of sync: a record held otherwise and one missing are counted and named, saying an apply publishes them",
      got[0] == "out_of_sync" and "2 names not in the directory as set: web, www; apply to publish" in got[1], got)
got = ad_zone_status(V, dc({**HELD, "@": [["A", "192.168.7.53"]]}), CTX)
check("out of sync: fabric's own record at the domain's name missing", got[0] == "out_of_sync" and ": @;" in got[1],
      got)
many = {**V, "dns": {"dynamic_zone_var": {"A": [{"name": f"h{i}", "ip": f"192.168.7.{i}"} for i in range(1, 9)]}}}
got = ad_zone_status(many, dc({}), CTX)
check("many waiting: the first five named, the rest counted", got[1].startswith("out of sync (8 names")
      and "h1, h2, h3, h4, h5 and 3 more" in got[1], got)


def down(req):
    raise ValidationError("the domain controller is not running")


got = ad_zone_status(V, down, CTX)
check("negative: a DC that does not answer is unreachable, saying what it said, never in sync",
      got == ("unreachable", "the directory did not answer (the domain controller is not running)"), got)

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
