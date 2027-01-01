"""The carry-over's `dns` part as a change to the settings (manual 1.3.7.16.2, 1.3.7.NEW-file), without a host: an
install in apart mode (`ad.<domain>`) carried into one in same-domain mode. What is added, what is listed and left,
and that a second run adds nothing.
    python3 tests/carryover/merge_dns_test.py"""
import copy
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[0:0] = [os.path.join(REPO, "src")]
from fabriclib.carryover.merge_dns import merge_dns  # noqa: E402
from fabriclib.common.errors import ValidationError  # noqa: E402

PASS = FAIL = 0
D = "lan.example.test"


def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"PASS {name}")
    else:
        FAIL += 1
        print(f"FAIL {name} {str(detail)[:900]}")


OLD = {
    "domain": D, "ad_domain": f"ad.{D}", "hostname": "fabric", "host_ip": "10.0.0.2",
    "dns_fabric_own": {"A": [{"name": "fabric", "ip": "10.0.0.2"}, {"name": "@", "ip": "10.0.0.2"}],
                       "CNAME": [{"name": "sso", "canonical": "fabric"}]},
    "dns": {
        "dynamic_zone_var": {
            "zone_authority": True,
            "A": [{"name": "fabric", "ip": "10.0.0.2"}, {"name": "@", "ip": "10.0.0.2"},
                  {"name": "npm", "ip": "10.0.0.7"}, {"name": "pair", "ip": "10.0.0.8"},
                  {"name": "pair", "ip": "10.0.0.9"}, {"name": "nas", "ip": "10.0.0.20"},
                  {"name": "taken", "ip": "10.0.0.30"}],
            "CNAME": [{"name": "sso", "canonical": "fabric"}, {"name": "files", "canonical": "npm"},
                      {"name": "dcalias", "canonical": f"dc-0001.ad.{D}."},
                      {"name": "_acme-challenge.old", "canonical": "elsewhere.example.org."}],
            "MX": [{"name": "@", "priority": 10, "exchange": "mail.example.org."}],
            "TXT": [{"name": "@", "text": "v=spf1 -all"}],
        },
        f"lab.{D}": {"zone_authority": True, "A": [{"name": "box", "ip": "10.0.9.1"}]},
        f"sub.ad.{D}": {"zone_authority": True},
    },
    "tsig_keys": [
        {"name": "acme-npm", "algorithm": "hmac-sha256", "domain": D, "records": ["npm"], "record_types": ["TXT"]},
        {"name": "ddns-all", "algorithm": "hmac-sha256", "domain": D, "any_name": True, "record_types": ["A"]},
        {"name": "lab-key", "algorithm": "hmac-sha256", "domain": f"lab.{D}", "any_name": True,
         "record_types": ["A"]},
        {"name": "ad-key", "algorithm": "hmac-sha256", "domain": f"sub.ad.{D}", "any_name": True},
        {"name": "lost", "algorithm": "hmac-sha256", "domain": D, "records": ["files"]},
    ],
    "bind_acls": {"trusted": ["10.0.0.0/24", "10.0.5.0/24"], "certbots": ["acme-npm"]},
    "bind_acl_policies": {"certbots": {"records": ["npm"], "record_types": ["TXT"]},
                          "writers": {"any_name": True, "domain": D}},
    "linked_zones": [{"zone": "other.example.test", "addresses": ["10.9.9.9"], "port": 53},
                     {"zone": f"ad.{D}", "addresses": ["10.0.0.3"], "port": 53}],
}
SECRETS = {"tsig_secrets": {"acme-npm": "QUJD", "ddns-all": "REVG", "lab-key": "R0hJ", "ad-key": "SktM"},
           "ca_password": "never-read-here"}
NEW = {
    "domain": D, "ad_domain": D, "hostname": "fabric", "host_ip": "10.0.0.2",
    "dns": {"dynamic_zone_var": {"zone_authority": True,
                                 "A": [{"name": "fabric", "ip": "10.0.0.2"}, {"name": "taken", "ip": "10.0.0.99"}],
                                 "CNAME": [{"name": "sso", "canonical": "fabric"}]}},
    "tsig_keys": [], "bind_acls": {"trusted": ["10.0.0.0/24"]},
}


def refuse(key, rtype, name):
    if key == "dynamic_zone_var" and name == "nas":
        raise ValidationError("nas is a joined machine's own name")
    if key == "dynamic_zone_var" and name == "@" and rtype in ("A", "AAAA", "CNAME"):
        raise ValidationError("the domain itself keeps its A record")


before = copy.deepcopy(NEW)
data, secrets, added, listed = merge_dns(NEW, OLD, SECRETS, refuse)
why = dict(listed)
zone = data["dns"]["dynamic_zone_var"]
check("this install's settings are not changed in place", NEW == before)
check("a record is added", {"name": "npm", "ip": "10.0.0.7"} in zone["A"] and f"A npm of {D}" in added, added)
check("two records of one name and type are both added",
      [r["ip"] for r in zone["A"] if r["name"] == "pair"] == ["10.0.0.8", "10.0.0.9"], zone["A"])
check("an alias is added", {"name": "files", "canonical": "npm"} in zone["CNAME"])
check("records at the domain's own name are added (MX, TXT)",
      zone.get("MX") == OLD["dns"]["dynamic_zone_var"]["MX"]
      and zone.get("TXT") == [{"name": "@", "text": "v=spf1 -all"}])
check("the old install's own names are not carried, and not listed",
      [r for r in zone["A"] if r["name"] in ("fabric", "@")] == [{"name": "fabric", "ip": "10.0.0.2"}]
      and not [w for w in why if w.startswith(("A fabric ", "A @ ", "CNAME sso "))], (zone["A"], listed))
check("a record of a name that is here is left and listed",
      {"name": "taken", "ip": "10.0.0.99"} in zone["A"] and {"name": "taken", "ip": "10.0.0.30"} not in zone["A"]
      and "there already" in why.get(f"A taken of {D}", ""), listed)
check("a record naming the old AD domain is listed",
      f"ad.{D}" in why.get(f"CNAME dcalias of {D}", "") and not [r for r in zone["CNAME"] if r["name"] == "dcalias"],
      listed)
check("a record the mode refuses is listed with the reason",
      why.get(f"A nas of {D}") == "nas is a joined machine's own name"
      and not [r for r in zone["A"] if r["name"] == "nas"], listed)
check("a zone is added with its records",
      data["dns"].get(f"lab.{D}") == OLD["dns"][f"lab.{D}"] and f"zone lab.{D}" in added, data["dns"])
check("a zone of the old AD domain is listed", f"zone sub.ad.{D}" in why and f"sub.ad.{D}" not in data["dns"], listed)
names = [k["name"] for k in data["tsig_keys"]]
check("a key that proves names is added with its secret",
      "acme-npm" in names and secrets["tsig_secrets"].get("acme-npm") == "QUJD", (names, secrets))
check("a key of another zone is added", "lab-key" in names and secrets["tsig_secrets"].get("lab-key") == "R0hJ")
check("a key for any name of the domain is listed in same-domain mode, with why",
      "ddns-all" not in names and "ddns-all" not in secrets["tsig_secrets"]
      and "any name" in why.get("TSIG key ddns-all", ""), listed)
check("a key of a zone of the old AD domain is listed", "ad-key" not in names and "TSIG key ad-key" in why, listed)
check("a key whose secret is not in the file is added and said so",
      "lost" in names and "lost" not in secrets["tsig_secrets"] and "new one" in why.get("TSIG key lost", ""), listed)
check("only TSIG secrets of keys added are returned", set(secrets) == {"tsig_secrets"}
      and set(secrets["tsig_secrets"]) == {"acme-npm", "lab-key"}, secrets)
check("no entry keeps a secret in the settings", not any("secret" in k for k in data["tsig_keys"]))
check("an ACL gains the entries it lacks", data["bind_acls"]["trusted"] == ["10.0.0.0/24", "10.0.5.0/24"]
      and data["bind_acls"]["certbots"] == ["acme-npm"], data["bind_acls"])
check("a policy for named records is added", data["bind_acl_policies"].get("certbots") ==
      OLD["bind_acl_policies"]["certbots"])
check("a policy for any name of the domain is listed in same-domain mode",
      "writers" not in data["bind_acl_policies"] and "ACL policy writers" in why, listed)
check("a linked zone is added", {"zone": "other.example.test", "addresses": ["10.9.9.9"], "port": 53}
      in data["linked_zones"])
check("a link to the old AD domain is listed", f"linked zone ad.{D}" in why
      and len(data["linked_zones"]) == 1, listed)

again, secrets2, added2, listed2 = merge_dns(data, OLD, SECRETS, refuse)
check("a second run adds nothing", again == data and added2 == [] and secrets2 == {}, (added2, secrets2))
check("a second run lists what the first left", {w for w, _ in listed2} >= {f"A taken of {D}", "TSIG key ddns-all"},
      listed2)

APART = {**NEW, "ad_domain": f"corp.{D}"}
data3, secrets3, added3, listed3 = merge_dns(APART, OLD, SECRETS)
why3 = dict(listed3)
check("apart mode takes a key for any name of the domain",
      "ddns-all" in [k["name"] for k in data3["tsig_keys"]] and secrets3["tsig_secrets"]["ddns-all"] == "REVG", listed3)
check("apart mode takes the policy for any name", "writers" in data3["bind_acl_policies"], listed3)
check("apart mode still lists what names the old AD domain", f"CNAME dcalias of {D}" in why3, listed3)

# an address the operator kept at the domain's own name (a reverse proxy's), where this install has its own
OLD5 = copy.deepcopy(OLD)
OLD5["dns"]["dynamic_zone_var"]["A"].append({"name": "@", "ip": "10.0.0.77"})
HERE5 = copy.deepcopy(NEW)
HERE5["dns"]["dynamic_zone_var"]["A"].append({"name": "@", "ip": "10.0.0.2"})
data5, _, added5, listed5 = merge_dns(HERE5, OLD5, SECRETS, refuse)
check("same-domain mode: an address at the domain's own name is listed as the domain controller's, not carried",
      "domain controller's address" in dict(listed5).get(f"A @ of {D}", "")
      and {"name": "@", "ip": "10.0.0.77"} not in data5["dns"]["dynamic_zone_var"]["A"], listed5)
data6, _, added6, listed6 = merge_dns({**HERE5, "ad_domain": f"corp.{D}"}, OLD5, SECRETS)
check("apart mode: the same record is listed as there already (this install's own is at that name)",
      "there already" in dict(listed6).get(f"A @ of {D}", ""), listed6)

EMPTY = {"domain": D, "ad_domain": D, "hostname": "fabric", "host_ip": "10.0.0.2"}
data4, secrets4, added4, listed4 = merge_dns(EMPTY, {"domain": D, "ad_domain": f"ad.{D}"}, {})
check("a source with no DNS settings adds nothing", added4 == [] and listed4 == [] and secrets4 == {}
      and data4 == EMPTY, (data4, added4))
try:
    merge_dns(EMPTY, {**OLD, "tsig_keys": [{"algorithm": "hmac-sha256"}]}, {})
    check("a key with no name in the source is refused", False)
except ValidationError as exc:
    check("a key with no name in the source is refused", "name" in str(exc), exc)

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
