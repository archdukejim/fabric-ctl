"""Same-domain mode: a record of the domain refused as it is added or renamed when the publisher would leave it
out (manual 1.4.1.15.2), without a DC: a joined machine's name, one AD holds, the domain's own name with a type
the DC keeps, a challenge name; nothing in apart mode, in another zone, or while the DC does not answer.
    python3 tests/dns/ad_zone/refuse_held_name_test.py"""
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path[0:0] = [os.path.join(REPO, "src")]
from fabriclib.common.errors import ValidationError  # noqa: E402
from fabriclib.dns.ad_zone.refuse_held_name import refuse_held_name  # noqa: E402

PASS = FAIL = 0
ZONE = "lan.example.test"
V = {"domain": ZONE, "ad_domain": ZONE}
ASKED = []


def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"PASS {name}")
    else:
        FAIL += 1
        print(f"FAIL {name} {str(detail)[:600]}")


def dc(req):
    ASKED.append(req)
    return {"machines": ["pc7", "fabric-host"], "ad": ["@", "dc-0001", "_ldap._tcp", "gc._msdcs"]}


def down(req):
    raise ValidationError("the domain controller is not running")


def why(rtype, name, data=V, key="dynamic_zone_var", request=dc):
    try:
        refuse_held_name(data, key, rtype, name, request=request)
        return ""
    except ValidationError as e:
        return str(e)


check("a free name passes, the DC asked for who holds what", why("A", "web") == "" and ASKED == [{"op": "holders"}])
check("refused: a joined machine's name, saying the directory keeps its address and what to do",
      "pc7.lan.example.test is a joined machine's own name" in why("A", "pc7") and "alias" in why("A", "pc7"))
check("...whatever its case, and given whole", "joined machine's own name" in why("AAAA", "PC7.lan.example.test."))
check("refused: a name AD holds that fabric did not write",
      "dc-0001.lan.example.test is a name the directory already holds" in why("CNAME", "dc-0001"))
del ASKED[:]
check("refused without asking the DC: AD's own trees and its service labels",
      "is the directory's own" in why("A", "_msdcs") and "is the directory's own" in why("SRV", "_tcp")
      and "is the directory's own" in why("A", "x.forestdnszones") and not ASKED, ASKED)
check("a service record beside AD's is fabric's to add", why("SRV", "_http._tcp") == "")
check("refused: the domain's own name with a type the DC keeps, saying which types it may take",
      all("keeps its " + t in why(t, "@") and "MX, TXT and SRV" in why(t, "@") for t in ("A", "AAAA", "CNAME"))
      and "keeps its A record" in why("A", ZONE))
check("the domain's own name takes MX, TXT and SRV", why("MX", "@") == why("TXT", "@") == why("SRV", "@") == "")
check("refused: a certificate's challenge name, at any depth",
      "is a certificate's challenge name" in why("TXT", "_acme-challenge.web")
      and "is a certificate's challenge name" in why("CNAME", "x._ACME-challenge.web"))
check("negative: apart mode refuses nothing and asks nothing",
      why("A", "pc7", {"domain": ZONE, "ad_domain": "ad.example.test"}) == ""
      and why("A", "@", {"domain": ZONE, "ad_domain": "ad.example.test"}) == "")
check("negative: another zone of the install is not the directory's", why("A", "pc7", key="corp.example.test") == "")
check("negative: a DC that does not answer refuses nothing here (the apply's publish names a clash)",
      why("A", "pc7", request=down) == "")
check("...but what needs no DC is still refused", "keeps its A record" in why("A", "@", request=down))

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
