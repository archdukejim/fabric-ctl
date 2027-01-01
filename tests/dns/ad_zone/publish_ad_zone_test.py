"""Same-domain mode's publish step (manual 1.4.1.15.1), without a DC: nothing asked in apart mode; the records
sent; the resolver made to forget each changed name; a clash raised once the rest is published; the DC's refusal
passed on.
    python3 tests/dns/ad_zone/publish_ad_zone_test.py"""
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path[0:0] = [os.path.join(REPO, "src")]
from fabriclib.common.errors import ValidationError  # noqa: E402
from fabriclib.dns.ad_zone.errors import NotAllPublished  # noqa: E402
from fabriclib.dns.ad_zone.publish_ad_zone import publish_ad_zone  # noqa: E402

PASS = FAIL = 0
ZONE = "lan.example.test"
V = {"domain": ZONE, "ad_domain": ZONE, "host_ip": "192.168.7.53", "install_resolver": True,
     "dns": {"dynamic_zone_var": {"zone_authority": True, "A": [{"name": "web", "ip": "192.168.7.20"}]}}}
SENT, FLUSHED = [], []


def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"PASS {name}")
    else:
        FAIL += 1
        print(f"FAIL {name} {str(detail)[:600]}")


def dc(answer):
    def request(req, container):
        SENT.append((req, container))
        if isinstance(answer, Exception):
            raise answer
        return answer
    return request


def flush(v, changed):
    FLUSHED.append(changed)
    return {"flushed": len(changed["names"]), "error": None}


DONE = {"added": ["web"], "changed": ["@"], "removed": ["old"], "same": 1, "clashes": {}}

check("apart mode: nothing is done, and the DC is not asked",
      publish_ad_zone({**V, "ad_domain": "ad.example.test"}, request=dc(DONE), flush=flush) is None
      and not SENT and not FLUSHED, SENT)
r = publish_ad_zone(V, request=dc(DONE), flush=flush, container="samba-x")
check("same-domain mode: the zone's records are sent to the DC's publisher, in its container",
      SENT == [({"op": "publish", "records": {"ns": [["A", "192.168.7.53"]], "web": [["A", "192.168.7.20"]]}},
                "samba-x")], SENT)
check("the resolver forgets each name added, changed or removed, the domain's own by its name",
      FLUSHED == [{"trees": [], "names": [f"web.{ZONE}", ZONE, f"old.{ZONE}"]}], FLUSHED)
check("and what was done is returned", r == {"added": ["web"], "changed": ["@"], "removed": ["old"], "same": 1,
                                            "flushed": 3, "flush_error": None}, r)
del SENT[:], FLUSHED[:]
try:
    publish_ad_zone(V, request=dc({**DONE, "clashes": {"pc7": "`pc7` is a joined machine's own name",
                                                       "dc1": "`dc1` is a name AD already holds"}}), flush=flush)
    why, kind = "", None
except ValidationError as e:
    why, kind = str(e), type(e)
check("negative: a clash fails the publish as NotAllPublished, naming each name and whose it is, and saying the "
      "rest went out", "`dc1` is a name AD already holds; `pc7` is a joined machine's own name" in why
      and "The other records were published" in why and kind is NotAllPublished, (kind, why))
check("and the resolver was still told of what did change", len(FLUSHED) == 1 and len(FLUSHED[0]["names"]) == 3)
del SENT[:], FLUSHED[:]
try:
    publish_ad_zone(V, request=dc(ValidationError("the domain controller is not running")), flush=flush)
    why, kind = "", None
except ValidationError as e:
    why, kind = str(e), type(e)
check("negative: the DC's refusal is passed on, and the resolver is not asked",
      why == "the domain controller is not running" and not FLUSHED and kind is ValidationError, (kind, why))
del SENT[:], FLUSHED[:]
publish_ad_zone(V, context={"link_delegations": {V["domain"]: [{"label": "lab", "zone": "lab." + V["domain"],
                                                                "addresses": ["10.9.9.9"]}]}},
                request=dc(DONE), flush=flush)
sent = SENT[0][0]["records"]
check("a linked zone below the domain is delegated in what is sent, from the render's context, with its glue",
      sent.get("lab") == [["NS", "ns.lab." + V["domain"]]] and sent.get("ns.lab") == [["A", "10.9.9.9"]], sent)

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
