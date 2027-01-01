"""Same-domain mode's certificates by DNS (manual 1.4.1.15.4), pure: the zone of each challenge name a key may
prove; what a key, an ACL and a record may not be on the domain; the zones that have a file; and BIND's zone list
and views as the templates render them in the mode.
    python3 tests/dns/ad_zone/challenge_zones_test.py"""
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path[0:0] = [os.path.join(REPO, "src")]
from fabriclib.common.errors import ValidationError  # noqa: E402
from fabriclib.common.jinja_env import jinja_env  # noqa: E402
from fabriclib.dns.ad_zone.challenge_zones import challenge_zones  # noqa: E402
from fabriclib.dns.ad_zone.check_domain_keys import check_domain_keys  # noqa: E402
from fabriclib.dns.file_zones import file_zones  # noqa: E402

PASS = FAIL = 0
ZONE = "lan.example.test"
KEYS = [{"name": "npm", "domain": ZONE, "records": ["web", "*.apps", "apps"], "record_types": ["TXT"]},
        {"name": "acme-pc7", "domain": ZONE, "records": ["web"], "record_types": ["TXT"]},
        {"name": "alias-key", "domain": ZONE, "records_with_aliases": ["files"], "record_types": ["TXT"]},
        {"name": "other", "domain": "corp.example.test", "records": ["www"], "record_types": ["TXT"],
         "any_name": False},
        {"name": "wide", "domain": "corp.example.test", "any_name": True, "record_types": ["TXT", "A"]}]
V = {"domain": ZONE, "ad_domain": ZONE, "host_ip": "192.168.7.53", "tsig_keys": KEYS,
     "bind_acls": {"trusted": ["192.168.7.0/24"], "updaters": ['key "acl-key"', "192.168.7.9"]},
     "bind_acl_policies": {"updaters": {"domain": ZONE, "records": ["mail"], "record_types": ["TXT"]}},
     "dns": {"dynamic_zone_var": {"zone_authority": True, "A": [{"name": "web", "ip": "192.168.7.20"}]},
             "corp.example.test": {"zone_authority": True}}}
APART = {**V, "ad_domain": "ad.example.test"}


def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"PASS {name}")
    else:
        FAIL += 1
        print(f"FAIL {name} {str(detail)[:900]}")


def refused(v):
    try:
        check_domain_keys(v)
        return ""
    except ValidationError as e:
        return str(e)


print("--- the zone of each challenge name")
got = challenge_zones(V, {"alias-key": ["files", "share"]})
names = [z["zone"] for z in got]
check("a zone for each name a key of the domain may prove, its aliases too, sorted; none for another zone's key",
      names == [f"_acme-challenge.{n}.{ZONE}" for n in ("apps", "files", "mail", "share", "web")], names)
by = {z["zone"]: z["grants"] for z in got}
check("a wildcard's challenge name is its base name's: one zone serves both, the key granted once",
      by[f"_acme-challenge.apps.{ZONE}"] == [{"key": "npm", "types": ["TXT"]}], by)
check("two keys that prove one name share its zone, each granted",
      by[f"_acme-challenge.web.{ZONE}"] == [{"key": "npm", "types": ["TXT"]}, {"key": "acme-pc7", "types": ["TXT"]}])
check("an ACL's records: each key in the ACL granted, its addresses not",
      by[f"_acme-challenge.mail.{ZONE}"] == [{"key": "acl-key", "types": ["TXT"]}])
check("negative: apart mode has no challenge zone (the key is granted the name in the domain's own zone)",
      challenge_zones(APART, {"alias-key": ["files"]}) == [])
check("negative: no key, no zone", challenge_zones({**V, "tsig_keys": [], "bind_acl_policies": {}}) == [])

print("--- what the domain's keys may not be")
check("keys that name their records, and another zone's key for any name, pass", refused(V) == "", refused(V))
why = refused({**V, "tsig_keys": [{"name": "all", "domain": ZONE, "any_name": True, "record_types": ["TXT"]}]})
check("refused: a key for any name of the domain, saying why and what to do instead",
      "TSIG key all may change any name of lan.example.test" in why and "takes no TSIG-signed update" in why
      and "Name the records it proves instead" in why, why)
why = refused({**V, "tsig_keys": [{"name": "zone-acme", "domain": ZONE, "primary": True, "record_types": ["TXT"]}]})
check("refused: a key for every challenge name of the domain", "zone-acme may change every challenge name" in why, why)
why = refused({**V, "bind_acl_policies": {"updaters": {"domain": ZONE, "any_name": True, "record_types": ["TXT"]}}})
check("refused: an ACL whose keys may change any name of the domain", "ACL updaters lets its keys change any name"
      in why, why)
why = refused({**V, "dns": {"dynamic_zone_var": {"TXT": [{"name": "_acme-challenge.web", "text": "x"}]}}})
check("refused: a record of the domain under _acme-challenge, whatever its type",
      "TXT record _acme-challenge.web of lan.example.test" in why and "a zone of its own" in why, why)
why = refused({**V, "dns": {"dynamic_zone_var": {"CNAME": [{"name": "x._ACME-challenge.web", "canonical": "a"}]}}})
check("...in any case, at any depth", "CNAME record x._acme-challenge.web" in why, why)
check("negative: a name that only contains the word is no challenge name",
      refused({**V, "dns": {"dynamic_zone_var": {"A": [{"name": "my_acme-challenge", "ip": "192.168.7.9"}]}}}) == "")
check("negative: apart mode refuses none of it",
      refused({**APART, "tsig_keys": [{"name": "all", "domain": ZONE, "any_name": True, "record_types": ["TXT"]}],
               "dns": {"dynamic_zone_var": {"TXT": [{"name": "_acme-challenge.web", "text": "x"}]}}}) == "")

print("--- the zones that have a file")
ctx = {"challenge_zones": got}
files = [z for z, _ in file_zones(V, ctx)]
check("same-domain mode: the domain's own zone has no file; the other zones and each challenge zone do",
      files == ["corp.example.test"] + names, files)
check("a challenge zone's file holds none of fabric's records", dict(file_zones(V, ctx))[names[0]] == {})
check("negative: apart mode renders the domain's file as before, under its own name, with its records",
      file_zones(APART, {"challenge_zones": []}) == [(ZONE, V["dns"]["dynamic_zone_var"]),
                                                     ("corp.example.test", {"zone_authority": True})])

print("--- BIND's zone list and views, as rendered")
env = jinja_env(os.path.join(REPO, "templates"))
BASE = {**V, "bind_acls": V["bind_acls"], "fabric_subnet": "10.255.0.0/24", "challenge_zones": got,
        "tsig_alias_grants": {"alias-key": ["files", "share"]}}
zones = env.get_template("bind9/config/named.conf.zones.j2").render(**BASE)
check("same-domain mode: no zone statement for the domain itself; the other zone keeps its own",
      f'zone "{ZONE}"' not in zones and 'zone "corp.example.test"' in zones, zones[:1500])
check("each challenge zone is declared with its file, and its key granted that one name and no other",
      f'zone "_acme-challenge.web.{ZONE}"' in zones and f'file "/var/lib/bind/db._acme-challenge.web.{ZONE}"' in zones
      and f'grant "npm" name _acme-challenge.web.{ZONE}. TXT;' in zones
      and f'grant "acme-pc7" name _acme-challenge.web.{ZONE}. TXT;' in zones
      and f'grant "acl-key" name _acme-challenge.mail.{ZONE}. TXT;' in zones
      and zones.count(f".{ZONE}. TXT;") == 6 and f"_acme-challenge {ZONE}" not in zones, zones)
apart = env.get_template("bind9/config/named.conf.zones.j2").render(**{**BASE, "ad_domain": "ad.example.test",
                                                                       "challenge_zones": []})
check("negative: apart mode declares the domain's zone with the keys' names granted in it, and no challenge zone",
      f'zone "{ZONE}"' in apart and f'grant "npm" name _acme-challenge.web.{ZONE}. TXT;' in apart
      and 'zone "_acme-challenge' not in apart, apart[:1500])
SPLIT = {"views": [{"ref": "v30", "view": "split-v30", "cidrs": ["192.168.30.0/24"], "rpz": "split-v30.rpz",
                    "names": ["web"]}], "rest": None}
conf = env.get_template("bind9/config/named.conf.j2").render(**BASE, split_views=SPLIT)
check("a network's view points at each challenge zone and the other zones of the default view, never at the domain "
      "(it has no zone there: the view reaches it through the resolver, as it reaches the AD zone)",
      f'zone "_acme-challenge.web.{ZONE}" {{ in-view "default"; }};' in conf
      and 'zone "corp.example.test" { in-view "default"; };' in conf
      and f'zone "{ZONE}" {{ in-view "default"; }};' not in conf, conf[-1500:])
conf = env.get_template("bind9/config/named.conf.j2").render(**{**BASE, "ad_domain": "ad.example.test",
                                                                "challenge_zones": []}, split_views=SPLIT)
check("negative: apart mode's view points at the domain's zone as before",
      f'zone "{ZONE}" {{ in-view "default"; }};' in conf, conf[-1500:])

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
