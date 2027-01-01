#!/usr/bin/env python3
"""The carry-over from a bundle (manual 1.3.7.17): a real bundle of a temporary install in apart mode, made and
opened with the real age, zstd and tar, carried into a second temporary install. The source's checks, what is read
from it, the settings file, the CA put in place, the DNS part with its apply and the DC stood in for, the record,
and the command's refusals. Root: owners are kept. The real services are the sandbox's.

    sudo python3 tests/carryover/carry_over_test.py
"""
import base64
import contextlib
import io
import json
import os
import shutil
import stat
import sys
import tempfile
import time

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))
import fabriclib.backup.make_backup as mb  # noqa: E402
import fabriclib.carryover.carry_dns as cd  # noqa: E402
import fabriclib.carryover.carry_over as co  # noqa: E402
import fabriclib.carryover.carry_people as cp  # noqa: E402
import fabriclib.carryover.carry_plan as cpl  # noqa: E402
import fabriclib.carryover.carry_realm as cr  # noqa: E402
import fabriclib.carryover.dump_realm as dr  # noqa: E402
import fabriclib.carryover.read_source as rs  # noqa: E402
import fabriclib.carryover.run_carry_over_command as rcc  # noqa: E402
from fabriclib.backup.bundle_key_from import bundle_key_from  # noqa: E402
from fabriclib.backup.make_bundle import make_bundle  # noqa: E402
from fabriclib.backup.section_paths import section_paths  # noqa: E402
from fabriclib.backup.sections import ORDER  # noqa: E402
from fabriclib.carryover.carried_settings import carried_settings  # noqa: E402
from fabriclib.carryover.carry_record import read_carry_record, write_carry_record  # noqa: E402
from fabriclib.carryover.check_source import check_source  # noqa: E402
from fabriclib.carryover.dump_plan import dump_plan  # noqa: E402
from fabriclib.carryover.parts import BUILT  # noqa: E402
from fabriclib.carryover.place_ca import place_ca  # noqa: E402
from fabriclib.carryover.write_settings_file import write_settings_file  # noqa: E402
from fabriclib.common.errors import ValidationError  # noqa: E402
from fabriclib.pki.common.cert_fingerprint import cert_fingerprint  # noqa: E402

FAILED = 0
PASS = "a passphrase for this test"
D = "lan.example.test"


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {str(detail)[:900]}"))


def refused(fn):
    try:
        fn()
    except ValidationError as exc:
        return str(exc)
    return None


def pem(seed):
    return ("-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(seed * 40).decode()
            + "-----END CERTIFICATE-----\n")


def write(path, text, owner=None, mode=0o600):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, mode)
    if owner:
        os.chown(path, owner, owner)


def tree(top):
    return sorted(os.path.relpath(os.path.join(d, f), top) for d, _, files in os.walk(top) for f in files)


tmp = tempfile.mkdtemp()
old_base = os.path.join(tmp, "old", "opt")
old_config = os.path.join(old_base, "fabric", "config")
V = {"domain": D, "ad_domain": f"ad.{D}", "hostname": "fabric", "host_ip": "10.0.0.2", "lan_cidr": "10.0.0.0/24",
     "lan_gateway": "10.0.0.1", "dns_server": "10.0.0.1", "dc_name": "dc-0001", "site_name": "home",
     "hostname_stepca": f"ca.{D}", "image_stepca": "smallstep/step-ca:1", "ad_netbios": "AD",
     "deploy_base_dir": old_base, "friendly_name": "Example", "install_kea": True, "ca_name": "Example CA",
     "cert_root_ca_days": 3650, "backup_keep": 5, "dns_filter": True, "signin_kerberos": True,
     "ad_password_policy": {"minimum_length": 14, "history": 24}, "ad_old_password_minutes": 5,
     "ad_kerberos_policy": {"ticket_hours": 8, "renew_days": 7, "skew_minutes": 5},
     "ad_tier_password_policies": {"fabric-admin": {"minimum_length": 20}}, "ad_signin_suffix": D,
     "radius_clients": [{"name": "ap-hall", "address": "10.0.0.30"}, {"name": "ap-new", "address": "10.0.0.31"}],
     "dns_fabric_own": {"A": [{"name": "fabric", "ip": "10.0.0.2"}], "CNAME": []},
     "dns": {"dynamic_zone_var": {"zone_authority": True,
                                  "A": [{"name": "fabric", "ip": "10.0.0.2"}, {"name": "npm", "ip": "10.0.0.7"},
                                        {"name": "nas", "ip": "10.0.0.20"}],
                                  "CNAME": [{"name": "files", "canonical": "npm"}]}},
     "tsig_keys": [{"name": "acme-npm", "algorithm": "hmac-sha256", "domain": D, "records": ["npm"],
                    "record_types": ["TXT"]},
                   {"name": "ddns-all", "algorithm": "hmac-sha256", "domain": D, "any_name": True}]}
SECRETS = {"ca_password": "the-old-ca-password", "tsig_secrets": {"acme-npm": "QUJD", "ddns-all": "REVG"},
           "radius_secrets": {"ap-hall": "the-hall-access-points-secret", "ap-gone": "of-a-client-removed"},
           "ad_admin_password": "never-carried"}
write(os.path.join(old_config, "vars.yaml"), yaml.safe_dump(V, sort_keys=False))
ca = os.path.join(old_base, "stepca", "data")
write(os.path.join(ca, "config", "ca.json"), "{}\n", owner=700)
write(os.path.join(ca, "certs", "root_ca.crt"), pem(b"old-root"), owner=700, mode=0o644)
write(os.path.join(ca, "secrets", "password"), "the-old-ca-password", owner=700)
write(os.path.join(ca, "db", "000001.vlog"), "issued certificates and ACME accounts\n", owner=700)
write(os.path.join(old_base, "nginx", "certs", "fabric.key"), "the old install's own service key\n")
dumps = os.path.join(tmp, "dumps", "secrets")
write(os.path.join(dumps, "fabric-secrets.yml"), yaml.safe_dump(SECRETS))
rs.DUMPED = os.path.join(dumps, "fabric-secrets.yml").lstrip("/")
PEOPLE = {"people": [{"uid": "alice", "uidNumber": 1000005, "hash": "aGFzaGhhc2hoYXNoaGFzaA=="}], "groups": []}
people_dir = os.path.join(tmp, "dumps", "directory")
write(os.path.join(people_dir, "carry-over", "people.json"), json.dumps(PEOPLE))
cp.PACKED = os.path.join(people_dir, "carry-over", "people.json").lstrip("/")
OLD_PLAN = {"site": "lan", "block": 7, "rules": [], "rules_kept": False, "networks": [],
            "vlans": [{"id": 20, "location": "", "name": "iot", "purpose": "", "access": "guest", "notes": ""}],
            "subnets": [{"name": "iot", "cidr": "10.7.20.0/24", "vlan": 20, "location": "", "kind": "dhcp",
                         "gateway": "10.7.20.1", "dhcp": True, "id": 2, "relay": "", "notes": "",
                         "allow_overlap": "", "options": [], "netboot": None, "ranges": [],
                         "addresses": [{"ip": "10.7.20.9", "kind": "reservation", "name": "bulb", "owner": "",
                                        "mac": "aa:bb:cc:00:00:09", "notes": "", "dns": False, "options": [],
                                        "netboot": None}]}]}
write(os.path.join(people_dir, "carry-over", "plan.json"), json.dumps({"site": "lan", "plan": OLD_PLAN}))
cpl.PACKED = os.path.join(people_dir, "carry-over", "plan.json").lstrip("/")
REALM = {"realm": "lan.test", "clients": [{"clientId": "account"}, {"clientId": "grafana", "secret": "old-app-secret"}],
         "identityProviders": [{"alias": "corp"}],
         "authenticationFlows": [{"alias": "browser", "topLevel": True, "builtIn": True},
                                 {"alias": "by-hand", "topLevel": True, "builtIn": False}],
         "components": {"org.keycloak.storage.UserStorageProvider": [
             {"name": "Samba AD", "providerId": "ldap", "config": {
                 "bindCredential": ["old-domain-password"], "usersDn": ["DC=ad,DC=lan,DC=test"],
                 "bindDn": ["CN=fabric-keycloak-dc-0001,OU=service-accounts,DC=ad,DC=lan,DC=test"]},
              "subComponents": {"org.keycloak.storage.ldap.mappers.LDAPStorageMapper": [
                  {"name": "groups", "config": {"groups.dn": ["OU=groups,dc=AD,dc=lan,dc=test"]}}]}},
             {"name": "Partner directory", "providerId": "ldap", "config": {
                 "bindCredential": ["partner-password"], "usersDn": ["DC=partner,DC=example"]}}]}}
realm_dir = os.path.join(tmp, "dumps", "signin")
write(os.path.join(realm_dir, "carry-over", "realm.json"), json.dumps(REALM))
cr.PACKED = os.path.join(realm_dir, "carry-over", "realm.json").lstrip("/")
folder = os.path.join(tmp, "backups")
mb.kept_plan_subnets = lambda: []
META = dict(mb._meta(old_base, V, "cold"), fabric_version="0.12.0")
FP = cert_fingerprint(pem(b"old-root"))
check("a whole bundle's manifest names the AD domain, the root's fingerprint and the parts it can feed",
      (META.get("ad_domain"), META.get("ca_fingerprint"), META.get("carry_over")) == (f"ad.{D}", FP, list(BUILT))
      and len(FP) == 95, META)
check("a bundle of some sections names no part", "carry_over" not in mb._meta(old_base, V, "online", {"dns"}))


def bundle(meta, kind, secrets_dir=dumps, people=people_dir, realm=realm_dir):
    extra = {"secrets": secrets_dir, "directory": people, "signin": realm}
    plan = [(s, section_paths(s, old_base, V), extra.get(s), None) for s in ORDER]
    time.sleep(1.1)             # a bundle's name holds its second: two of one kind are never made in one
    return make_bundle(plan, "fabric", meta, kind, passphrase=PASS, folder=folder)


src = bundle(META, "manual")
older = bundle({k: v for k, v in META.items() if k != "carry_over"}, "scheduled")
partial = bundle(dict(META, only=["dns"]), "uninstall")
tampered = bundle(dict(META, ca_fingerprint=cert_fingerprint(pem(b"another-root"))), "reinstall")

# --- the source's checks
check("positive: a whole bundle of this release is a source", check_source(src, "0.12.0")["domain"] == D)
check("negative: a bundle made before the carry-over is refused, with the way out",
      "upgrade the old install" in (refused(lambda: check_source(older, "0.12.0")) or ""))
check("negative: a bundle of a newer fabric is refused, naming both versions",
      "newer than this package (0.11.9)" in (refused(lambda: check_source(src, "0.11.9")) or ""))
check("negative: a bundle of some sections is refused", refused(lambda: check_source(partial, "0.12.0")) is not None)
check("negative: a bundle of this same domain is a restore, and the message says so",
      "fabricctl restore" in (refused(lambda: check_source(src, "0.12.0", {"domain": D, "ad_domain": f"ad.{D}"}))
                              or ""))
check("positive: the same domain with another AD domain is a carry-over",
      refused(lambda: check_source(src, "0.12.0", {"domain": D, "ad_domain": D})) is None)
write(os.path.join(tmp, "not-a-bundle.tar"), "not a tar\n")
check("negative: a file that is not a bundle is refused",
      "not a fabric bundle" in (refused(lambda: check_source(os.path.join(tmp, "not-a-bundle.tar"), "0.12.0")) or ""))

# --- what is read
manifest = check_source(src, "0.12.0")
check("negative: a wrong passphrase opens nothing",
      refused(lambda: bundle_key_from(src, passphrase="a wrong one, long enough")) is not None)
identity = bundle_key_from(src, passphrase=PASS)
scratch = os.path.join(tmp, "run")
os.makedirs(scratch)
old, held = rs.read_source(src, identity, manifest, scratch_root=scratch)
check("positive: the source's vars.yaml and fabric's own secrets are read", old == V and held == SECRETS, (old, held))
check("...and nothing of them is left unpacked", os.listdir(scratch) == [], os.listdir(scratch))
check("positive: a plan reads no secret", rs.read_source(src, identity, manifest, secrets=False,
                                                         scratch_root=scratch) == (V, None))
write(os.path.join(old_config, "fabric-secrets.yml"), yaml.safe_dump({"ca_password": "in-the-file"}))
filed = bundle(META, "uninstall", secrets_dir=None)
os.remove(os.path.join(old_config, "fabric-secrets.yml"))
check("positive: secrets an install kept in its file are read from the settings",
      rs.read_source(filed, bundle_key_from(filed, passphrase=PASS), manifest, scratch_root=scratch)[1]
      == {"ca_password": "in-the-file"})

# --- the settings
kept, left = carried_settings(V, ("settings",))
check("positive: settings are carried, the CA's and the filter's among them",
      all(kept.get(k) == V[k] for k in ("friendly_name", "install_kea", "ca_name", "cert_root_ca_days",
                                        "backup_keep", "dns_filter", "signin_kerberos")), kept)
check("negative: the permanent settings, the host's own and what a render makes are never carried",
      not set(kept) & {"domain", "ad_domain", "ad_netbios", "hostname", "host_ip", "lan_cidr", "lan_gateway",
                       "dns_server", "dc_name", "site_name", "hostname_stepca", "image_stepca", "deploy_base_dir",
                       "dns_fabric_own"} and "domain" in left and "ad_netbios" in left, kept)
check("positive: the domain's policies are carried though named ad_*: password, tiers' passwords, Kerberos "
      "tickets, the old password's minutes (left out, each would go back to setup's default)",
      all(kept.get(k) == V[k] for k in ("ad_password_policy", "ad_tier_password_policies", "ad_kerberos_policy",
                                        "ad_old_password_minutes")) and "ad_signin_suffix" in left, (kept, left))
check("...nor the dns part's, which are merged after setup", not set(kept) & {"dns", "tsig_keys"})
check("positive: the pki part alone carries only the CA's settings",
      carried_settings(V, ("pki",))[0] == {"ca_name": "Example CA", "cert_root_ca_days": 3650})
work = os.path.join(tmp, "work")
out = write_settings_file(V, ("settings",), work)
with open(out["path"]) as f:
    written = f.read()
check("positive: the settings file is written root-only, and is a settings file",
      out["state"] == "written" and stat.S_IMODE(os.stat(out["path"]).st_mode) == 0o600
      and stat.S_IMODE(os.stat(work).st_mode) == 0o700 and yaml.safe_load(written) == kept, out)
check("positive: a second run writes nothing", write_settings_file(V, ("settings",), work)["state"] == "same")
write(out["path"], written + "friendly_name: Edited\n")
check("negative: a file the operator changed is left as it is",
      write_settings_file(V, ("settings",), work)["state"] == "kept"
      and open(out["path"]).read().endswith("friendly_name: Edited\n"))

# --- the CA
new_base = os.path.join(tmp, "new", "opt")
new_config = os.path.join(new_base, "fabric", "config")
bad = bundle_key_from(tampered, passphrase=PASS)
check("negative: a CA that is not the manifest's is refused, and nothing is placed",
      "nothing was placed" in (refused(lambda: place_ca(new_base, new_config, tampered, bad,
                                                        check_source(tampered, "0.12.0"), SECRETS)) or "")
      and not os.path.exists(os.path.join(new_base, "stepca")) and os.listdir(new_base) == [], tree(new_base))
check("negative: no CA password in the bundle: refused, nothing placed",
      "no CA password" in (refused(lambda: place_ca(new_base, new_config, src, identity, manifest, {})) or "")
      and os.listdir(new_base) == [])
check("negative: a bundle of an install with no CA: refused",
      "names no CA" in (refused(lambda: place_ca(new_base, new_config, src, identity,
                                                 dict(manifest, ca_fingerprint=""), SECRETS)) or ""))
did = place_ca(new_base, new_config, src, identity, manifest, SECRETS)
placed = os.path.join(new_base, "stepca", "data")
check("positive: the CA is put in place whole, its owners kept",
      did == {"fingerprint": FP, "state": "placed"}
      and tree(os.path.join(new_base, "stepca")) == tree(os.path.join(old_base, "stepca"))
      and os.stat(os.path.join(placed, "db", "000001.vlog")).st_uid == 700
      and stat.S_IMODE(os.stat(os.path.join(placed, "secrets", "password")).st_mode) == 0o600, tree(new_base))
with open(os.path.join(new_config, "fabric-secrets.yml")) as f:
    saved = yaml.safe_load(f)
check("positive: the CA's password is in fabric's secrets file (0600), and no other secret of the old install",
      saved == {"ca_password": "the-old-ca-password"}
      and stat.S_IMODE(os.stat(os.path.join(new_config, "fabric-secrets.yml")).st_mode) == 0o600, saved)
check("negative: nothing else of the section is unpacked (the old install's own certificates), no scratch left",
      sorted(os.listdir(new_base)) == ["fabric", "stepca"], os.listdir(new_base))
check("positive: a second run finds that CA and changes nothing",
      place_ca(new_base, new_config, src, identity, manifest, SECRETS)["state"] == "same")
write(os.path.join(placed, "certs", "root_ca.crt"), pem(b"a-new-install's-own"), mode=0o644)
check("negative: an install with a CA of its own is refused",
      "has a CA already" in (refused(lambda: place_ca(new_base, new_config, src, identity, manifest, SECRETS))
                             or ""))
write(os.path.join(placed, "certs", "root_ca.crt"), pem(b"old-root"), owner=700, mode=0o644)

# --- the record
write_carry_record(new_config, "pki", manifest, src, ["the CA put in place"], [], False, work)
check("positive: before setup the record is in the work folder",
      os.path.exists(os.path.join(work, "carry-over.json"))
      and not os.path.exists(os.path.join(new_config, "carry-over.json"))
      and read_carry_record(new_config, work)["pki"]["made"] == manifest["made"])

# --- the dns part, on the set-up install (same-domain mode); the apply and the DC stood in for
NEW = {"domain": D, "ad_domain": D, "hostname": "fabric", "host_ip": "10.0.0.2",
       "dns": {"dynamic_zone_var": {"zone_authority": True, "A": [{"name": "fabric", "ip": "10.0.0.2"}]}}}
vars_file = os.path.join(new_config, "vars.yaml")
write(vars_file, yaml.safe_dump(NEW, sort_keys=False))
cd.vars_lock = contextlib.nullcontext
applies = []


def dc(req):
    return {"machines": ["nas"], "ad": []}


def load(path):
    with open(path) as f:
        return yaml.safe_load(f)


plan = cd.carry_dns(new_config, V, None, dry=True, request=dc)
check("positive: a plan lists what would be added and left, and changes nothing",
      f"A npm of {D}" in plan["added"] and "TSIG key acme-npm" in plan["added"]
      and {w for w, _ in plan["listed"]} == {f"A nas of {D}", "TSIG key ddns-all"} and load(vars_file) == NEW, plan)


def failing():
    applies.append("fail")
    if applies.count("fail") == 1:
        raise ValidationError("BIND refused the zone")


why = refused(lambda: cd.carry_dns(new_config, V, SECRETS, apply=failing, request=dc)) or ""
check("negative: when the apply refuses them, the settings and secrets are as before and the apply is run again",
      "taken out again" in why and "BIND refused the zone" in why and load(vars_file) == NEW
      and load(os.path.join(new_config, "fabric-secrets.yml")).get("tsig_secrets") in (None, {})
      and applies == ["fail", "fail"], (why, applies))
applies.clear()
did = cd.carry_dns(new_config, V, SECRETS, apply=lambda: applies.append("apply"), request=dc)
now = load(vars_file)
check("positive: records and the key are added, and one apply is run",
      {"name": "npm", "ip": "10.0.0.7"} in now["dns"]["dynamic_zone_var"]["A"]
      and {"name": "files", "canonical": "npm"} in now["dns"]["dynamic_zone_var"]["CNAME"]
      and [k["name"] for k in now["tsig_keys"]] == ["acme-npm"] and applies == ["apply"], (now, applies))
check("positive: the carried key keeps its secret; the CA's password stays; nothing else of the old install's",
      load(os.path.join(new_config, "fabric-secrets.yml"))
      == {"ca_password": "the-old-ca-password", "tsig_secrets": {"acme-npm": "QUJD"}})
check("negative: a joined machine's name and a key for any name of the domain are listed, not carried",
      dict(did["listed"]).keys() == {f"A nas of {D}", "TSIG key ddns-all"}
      and not [r for r in now["dns"]["dynamic_zone_var"]["A"] if r["name"] == "nas"], did["listed"])
again = cd.carry_dns(new_config, V, SECRETS, apply=lambda: applies.append("apply"), request=dc)
check("positive: a second run adds nothing and runs no apply",
      again["added"] == [] and applies == ["apply"] and load(vars_file) == now, again)
write_carry_record(new_config, "dns", manifest, src, did["added"], did["listed"], True, work)
record = read_carry_record(new_config, work)
check("positive: after setup the record moves into fabric's config folder, the earlier parts with it",
      not os.path.exists(os.path.join(work, "carry-over.json")) and set(record) == {"pki", "dns"}
      and [f"A nas of {D}", dict(did["listed"])[f"A nas of {D}"]] in record["dns"]["listed"]
      and stat.S_IMODE(os.stat(os.path.join(new_config, "carry-over.json")).st_mode) == 0o600, record)

# --- the people part: the file handed to the DC (stood in for here; the real DCs are tests/samba/carry_people.py)
asked_dc = []


def new_dc(req):
    asked_dc.append(req)
    return {"added": ["person alice"], "listed": [["alice in directory-admins", "a tier's group is never carried"]]}


NEWV = {"site_name": "hq", "ldap_groups": [{"name": "users", "gidNumber": 5000},
                                           {"name": "auditors", "gidNumber": 5003, "bundle": "auditor"}]}
out = cp.carry_people(NEWV, src, identity, request=new_dc, scratch_root=scratch)
check("positive: the bundle's people file is handed to the new DC whole, with this install's site, gid and groups",
      asked_dc[-1] == {"op": "import", "data": PEOPLE, "site": "hq", "gid": 5000, "passwords": True,
                       "bundles": ["auditors", "users"], "dry": False}
      and out == {"added": ["person alice"],
                  "listed": [("alice in directory-admins", "a tier's group is never carried")]}, asked_dc[-1])
check("...and nothing of it is left unpacked", os.listdir(scratch) == [], os.listdir(scratch))
cp.carry_people(NEWV, src, identity, passwords=False, dry=True, request=new_dc, scratch_root=scratch)
check("positive: --no-passwords and a plan reach the DC as such",
      (asked_dc[-1]["passwords"], asked_dc[-1]["dry"]) == (False, True))
nopeople = bundle(META, "scheduled", people=None)
check("negative: a bundle made while its DC was not running holds no people: refused, saying so",
      "holds no people" in (refused(lambda: cp.carry_people(NEWV, nopeople, bundle_key_from(nopeople,
                                                                                            passphrase=PASS),
                                                            request=new_dc, scratch_root=scratch)) or "")
      and os.listdir(scratch) == [])

# --- the plan part: the plan's write and reads stood in for (the real DC is the sandbox's rebuild); its rules
# run for real (tests/carryover/plan_changes_test.py has each of them)
HERE_PLAN = {"site": "hq", "block": None, "rules": [], "rules_kept": False, "vlans": [], "subnets": [],
             "networks": [], "domain_options": None, "site_options": {}}
HERE_READ = {"sites": [{"name": "hq", "created": "x", "block": None}], "plans": {"hq": {}}, "option_sets": {}}
edits, applies = [], []


def edit(v, actor, site, event, change, source="cli", networks=False):
    changes, _, detail, _ = change(dict(HERE_PLAN), HERE_READ, [])
    edits.append({"actor": actor, "site": site, "event": event, "changes": changes, "detail": detail,
                  "networks": networks})


def carry_the_plan(bundle_path, dry=False):
    return cpl.carry_plan(NEWV, bundle_path, bundle_key_from(bundle_path, passphrase=PASS), "pat", dry=dry,
                          apply=lambda: applies.append(1), edit=edit, read=lambda v, of="": HERE_READ,
                          networks=lambda v: [], scratch_root=scratch)


out = carry_the_plan(src, dry=True)
check("positive: a plan of the address plan names what would be added, and writes and applies nothing",
      {"the site's number 7", "VLAN 20 (iot)", "subnet iot (10.7.20.0/24)", "address 10.7.20.9 of iot"}
      <= set(out["added"]) and edits == [] and applies == [] and os.listdir(scratch) == [], out)
out = carry_the_plan(src)
check("positive: the old site's plan is written to this site's in one audited change, as the plan's own edits "
      "are (every site's networks read for the overlap rule), then applied once",
      len(edits) == 1 and edits[0]["event"] == "IPAM_PLAN_CARRIED" and edits[0]["site"] == ""
      and edits[0]["networks"] is True and edits[0]["actor"] == "pat"
      and [c["what"] for c in edits[0]["changes"]] == ["block", "vlan", "subnet", "address"]
      and all(c["site"] == "hq" for c in edits[0]["changes"]) and applies == [1]
      and "VLAN 20 (iot)" in out["added"] and edits[0]["detail"] == "carried=4 left=0", (edits, out))
check("...and nothing of the file is left unpacked", os.listdir(scratch) == [], os.listdir(scratch))
HERE_PLAN.update(block=7, vlans=list(OLD_PLAN["vlans"]), subnets=list(OLD_PLAN["subnets"]))
out = carry_the_plan(src)
check("positive: a second run adds nothing, writes no change and does not apply",
      out == {"added": [], "listed": []} and edits[-1]["changes"] == [] and applies == [1], (out, applies))
HERE_PLAN.update(block=None, vlans=[], subnets=[])
check("negative: a bundle made while its DC was not running holds no address plan: refused, saying so",
      "holds no address plan" in (refused(lambda: carry_the_plan(nopeople)) or "") and os.listdir(scratch) == [])
write(os.path.join(people_dir, "carry-over", "plan.json"), json.dumps(["not", "a", "plan"]))
notplan = bundle(META, "manual")
write(os.path.join(people_dir, "carry-over", "plan.json"), json.dumps({"site": "lan", "plan": OLD_PLAN}))
check("negative: a plan file that is not a plan is refused, and nothing is written",
      "not a carry-over's" in (refused(lambda: carry_the_plan(notplan)) or "") and len(edits) == 2, edits)
dumped = dump_plan({"site_name": "lan"}, os.path.join(tmp, "plan-dump"),
                   read=lambda v, of="": {"sites": [{"name": "lan", "created": "x", "block": 7}],
                                          "plans": {"lan": {"vlans": OLD_PLAN["vlans"], "subnets": []}}})
held = json.load(open(dumped))
check("the plan file a bundle gains: this site's plan with its number, written root-only",
      held["site"] == "lan" and held["plan"]["block"] == 7 and held["plan"]["vlans"] == OLD_PLAN["vlans"]
      and stat.S_IMODE(os.stat(dumped).st_mode) == 0o600
      and stat.S_IMODE(os.stat(os.path.dirname(dumped)).st_mode) == 0o700, held)

# --- the signin part: Keycloak stood in for (the real one is the sandbox's rebuild)
calls = []


class Keycloak:
    refuse = False

    def call(self, method, path, body=None, ok=(), allow=()):
        calls.append((method, path, body))
        return (500 if self.refuse and method == "POST" else 204), {}


def run_realm(dry=False, v=None):
    return cr.carry_realm(new_config, v or {"domain": "lan.test", "install_keycloak": True,
                                            "ad_base_dn": "DC=lan,DC=test"}, src, identity, dry=dry,
                          admin=lambda v, s: (Keycloak(), "lan.test"),
                          converge=lambda vars_path, secrets_path: calls.append(("converge", vars_path)),
                          secrets=lambda path, v: {"ad_keycloak_password": "new-domain-password"},
                          scratch_root=scratch)


out = run_realm(dry=True)
check("positive: a plan names the realm, each client that is not Keycloak's own, the provider and the flow made by "
      "hand, and that second factors are not carried; Keycloak is not asked",
      out["added"] == ["realm lan.test: its settings, roles and signing keys", "client grafana (with its secret)",
                       "identity provider corp", "sign-in flow by-hand"]
      and out["listed"][0][0].startswith("second factors") and calls == [], (out, calls))
out = run_realm()
sent = calls[1][2] if len(calls) > 1 else {}
check("positive: this install's realm is deleted, the old one made whole, then fabric's convergence run",
      [(c[0], c[1]) for c in calls] == [("DELETE", "/lan.test"), ("POST", ""),
                                        ("converge", os.path.join(new_config, "vars.yaml"))], calls)
check("positive: every client's secret reaches Keycloak as it was; the old domain's directory password never does",
      sent.get("clients", [{}, {}])[1].get("secret") == "old-app-secret"
      and "old-domain-password" not in json.dumps(sent))
links = sent.get("components", {}).get("org.keycloak.storage.UserStorageProvider") or [{}, {}]
check("positive: fabric's own directory link reaches Keycloak pointed at this domain, its mappers too (whatever "
      "the case), so the convergence knows it for its own and no second link is made",
      links[0]["config"]["usersDn"] == ["DC=lan,DC=test"]
      and links[0]["config"]["bindDn"] == ["CN=fabric-keycloak-dc-0001,OU=service-accounts,DC=lan,DC=test"]
      and "dc=ad" not in json.dumps(links[0]).lower()
      and links[0]["config"]["bindCredential"] == ["new-domain-password"], links[0])
check("negative: a link an admin made to another directory is left as it is, its password too",
      links[1]["config"] == {"bindCredential": ["partner-password"], "usersDn": ["DC=partner,DC=example"]}, links[1])
check("...and nothing of the file is left unpacked", os.listdir(scratch) == [], os.listdir(scratch))
calls.clear()
Keycloak.refuse = True
said = refused(run_realm) or ""
check("negative: Keycloak refusing the realm: this install's own is made again (the convergence), and it says so",
      "own realm was made again" in said and calls[-1][0] == "converge", (said, calls))
Keycloak.refuse = False
calls.clear()
check("negative: a realm of another name is refused before anything is changed",
      "only under its own name" in (refused(lambda: run_realm(v={"domain": "other.test"})) or "") and calls == [])
norealm = bundle(META, "scheduled", realm=None)
check("negative: a bundle made while Keycloak was not running holds no realm: refused, saying so",
      "holds no realm" in (refused(lambda: cr.carry_realm(
          new_config, {"domain": "lan.test"}, norealm, bundle_key_from(norealm, passphrase=PASS),
          scratch_root=scratch)) or ""))

# the realm's export at bundle time: Keycloak's own tool inside its container, its output never repeated
ran = []


def docker(cmd, capture_output=True, timeout=0):
    ran.append(cmd)

    class Res:
        returncode = 1 if ("export" in cmd and docker.fail) else 0
        stdout = b'{"realm": "lan.test"}' if "cat" in cmd else b"the admin password is hunter2"
        stderr = b""
    return Res()


docker.fail = False
made = dr.dump_realm({"domain": "lan.test"}, os.path.join(tmp, "realm-dump"), run=docker)
check("positive: the realm is exported without users beside the running server, read back and removed there; the "
      "file is root-only",
      ran[0][:4] == ["docker", "exec", "-e", "KC_HTTP_MANAGEMENT_PORT=9009"] and "--optimized" in ran[0]
      and ran[0][ran[0].index("--users") + 1] == "skip" and "rm" in ran[-1]
      and json.load(open(made)) == {"realm": "lan.test"} and stat.S_IMODE(os.stat(made).st_mode) == 0o600, ran)
docker.fail = True
ran.clear()
said = refused(lambda: dr.dump_realm({"domain": "lan.test"}, os.path.join(tmp, "realm-dump2"), run=docker)) or ""
check("negative: the export failing is refused with its exit status alone (its output is never repeated), and the "
      "container's folder is still removed",
      "exit 1" in said and "hunter2" not in said and "rm" in ran[-1]
      and not os.path.exists(os.path.join(tmp, "realm-dump2", "carry-over")), said)

# --- the command
audits = []
co.write_audit = lambda *a, **k: audits.append(a)
asked = []
rcc.ask = lambda key, prompt: asked.append(key) or "no"
CLI = os.path.join(ROOT, "src", "fabriclib", "cli.py")
keyfile = os.path.join(tmp, "key")
write(keyfile, PASS + "\n")


def run(args, base, work_dir):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        status = rcc.run_carry_over_command(args, base, CLI, work_dir)
    return status, out.getvalue(), err.getvalue()


fresh = os.path.join(tmp, "fresh", "opt")
work2 = os.path.join(tmp, "work2")
os.makedirs(fresh)
# covers: cli:carry-over cli:carry-over.run -
check("usage: no arguments, and a run with no file",
      run([], fresh, work2)[0] == 2 and run(["run"], fresh, work2)[0] == 2)
check("positive: status on a host where nothing ran", "no part" in run(["status"], fresh, work2)[1])
# covers: cli:carry-over.status -
check("negative: status takes no argument", run(["status", "more"], fresh, work2)[0] == 2)
for part, word in (("dhcp", "no part 'dhcp'"), ("dns", "once fabric is set up"),
                   ("people", "once fabric is set up"), ("signin", "once fabric is set up"),
                   ("bogus", "no part 'bogus'")):
    status, _, err = run(["run", src, "--only", part, "--key-file", keyfile], fresh, work2)
    check(f"negative: --only {part} before setup is refused, nothing changed",
          status == 1 and word in err and os.listdir(fresh) == [] and not os.path.exists(work2), err)
status, _, err = run(["run", src, "--only", "--key-file", keyfile], fresh, work2)
check("negative: --only with no part is refused", status == 1 and "--only needs a part" in err, err)
status, _, err = run(["run", src, "--only", "pki", "--key-file", keyfile], new_base, work2)
check("negative: --only pki on a set-up install is refused", status == 1 and "runs before setup" in err, err)
# covers: cli:carry-over.plan -
status, _, err = run(["plan", older, "--key-file", keyfile], fresh, work2)
check("negative: the command refuses a bundle made before the carry-over", status == 1 and "upgrade" in err, err)
write(os.path.join(tmp, "wrong-key"), "a wrong passphrase, long\n")
status, _, err = run(["plan", src, "--key-file", os.path.join(tmp, "wrong-key")], fresh, work2)
check("negative: the command refuses a wrong key", status == 1 and err.startswith("error:"), err)
# covers: cli:carry-over cli:carry-over.plan +
status, out, err = run(["plan", src, "--key-file", keyfile], fresh, work2)
check("positive: plan says what each part would do, and changes nothing",
      status == 0 and "settings written to a settings file" in out and f"root {FP}" in out
      and out.count("runs once fabric is set up here") == 5
      and os.listdir(fresh) == [] and not os.path.exists(work2), out + err)
# covers: ask:carry_over.confirm -
status, out, _ = run(["run", src, "--key-file", keyfile], fresh, work2)
check("negative: a run not confirmed changes nothing",
      status == 1 and asked == ["carry_over.confirm"] and "nothing changed" in out and os.listdir(fresh) == []
      and not os.path.exists(work2), out)
# covers: cli:carry-over.run ask:carry_over.confirm +
rcc.ask = lambda key, prompt: asked.append(key) or "yes"
status, out, err = run(["run", src, "--key-file", keyfile], fresh, work2)
check("positive: a run before setup, confirmed, writes the settings file, places the CA and says how to run setup",
      status == 0 and f"sudo fabricctl setup --file {os.path.join(work2, 'vars.yaml')}" in out
      and os.path.exists(os.path.join(fresh, "stepca", "data", "config", "ca.json"))
      and yaml.safe_load(open(os.path.join(work2, "vars.yaml")))["ca_name"] == "Example CA", out + err)
placed = yaml.safe_load(open(os.path.join(fresh, "fabric", "config", "fabric-secrets.yml")))
check("positive: the shared secret of a RADIUS client the settings name is kept (an access point holds its copy); "
      "none is placed for a client without one, or for one the settings no longer name",
      placed.get("radius_secrets") == {"ap-hall": "the-hall-access-points-secret"}
      and "1 RADIUS client(s) kept (ap-hall)" in out and placed.get("ca_password") == "the-old-ca-password"
      and "ad_admin_password" not in placed, (placed, out))
check("...each part recorded and audited",
      set(json.load(open(os.path.join(work2, "carry-over.json")))) == {"settings", "pki"}
      and [a[1] for a in audits] == ["CARRY_OVER_SETTINGS", "CARRY_OVER_PKI"], audits)
# covers: cli:carry-over.status +
status, out, _ = run(["status"], fresh, work2)
check("positive: status names the parts run and their source",
      status == 0 and "settings:" in out and "pki:" in out and os.path.basename(src) in out, out)
status, out, err = run(["run", src, "--yes", "--key-file", keyfile], fresh, work2)
check("positive: the run again changes nothing", status == 0 and "holds them already" in out
      and "is in place already" in out, out + err)
co.carry_people = lambda v, path, identity, passwords=True, dry=False: (
    asked_dc.append({"dry": dry, "passwords": passwords, "site": v.get("site_name")})
    or {"added": ["person alice"], "listed": [("alice in directory-admins", "a tier's group is never carried")]})
co.sync_grants = lambda v, actor, source, quiet=False: asked_dc.append("grants")
plan_runs = []
co.carry_plan = lambda v, path, identity, actor="root", dry=False: (
    plan_runs.append(dry) or {"added": ["VLAN 20 (iot)"], "listed": [("the site's access rules", "not carried")]})
machine_runs = []
co.carry_machines = lambda v, path, identity, dry=False: (
    machine_runs.append(dry) or {"added": [], "listed": [("machine nas (server)", "it is still joined to the old "
                                                                                  "domain")]})
realm_runs = []
co.carry_realm = lambda config_dir, v, path, identity, dry=False: (
    realm_runs.append(dry) or {"added": ["realm lan.test: its settings, roles and signing keys", "client grafana"],
                               "listed": [cr.SECOND_FACTORS]})
status, out, err = run(["plan", src, "--key-file", keyfile], new_base, work2)
check("positive: on the set-up install the plan shows the dns part, with what is left and why",
      status == 0 and "dns:" in out and "runs before setup, and fabric is set up here" in out, out + err)
check("positive: ...and the people it would add, what it leaves, and that passwords are kept; nothing is made",
      "add: person alice" in out and "alice in directory-admins" in out and "keeps their password" in out
      and "once they have signed in at fabric's sign-in page" in out
      and asked_dc[-1] == {"dry": True, "passwords": True, "site": asked_dc[-1]["site"]}, out)
check("positive: ...and the address plan's entries it would add and leave; nothing is written",
      "plan:" in out and "add: VLAN 20 (iot)" in out and "left: the site's access rules" in out
      and plan_runs == [True], out)
status, out, err = run(["run", src, "--only", "plan", "--yes", "--key-file", keyfile], new_base, work2)
record = json.load(open(os.path.join(new_config, "carry-over.json"))) if status == 0 else {}
check("positive: run --only plan carries the address plan, and records and audits the part",
      status == 0 and plan_runs[-1] is False and "plan: 1 added, 1 left" in out
      and record.get("plan", {}).get("did") == ["VLAN 20 (iot)"] and audits[-1][1] == "CARRY_OVER_PLAN", out + err)
# covers: cli:carry-over.run +
status, out, err = run(["run", src, "--only", "people", "--no-passwords", "--yes", "--key-file", keyfile],
                       new_base, work2)
record = json.load(open(os.path.join(new_config, "carry-over.json"))) if status == 0 else {}
check("positive: run --only people --no-passwords carries the people without hashes, compiles the grants, and "
      "records and audits the part",
      status == 0 and asked_dc[-2:] == [{"dry": False, "passwords": False, "site": asked_dc[-2]["site"]}, "grants"]
      and "people" in record and audits[-1][1] == "CARRY_OVER_PEOPLE", out + err)

status, out, err = run(["plan", src, "--key-file", keyfile], new_base, work2)
check("the set-up install has no single sign-on: the plan says so, and the run of the people above passed signin by",
      "single sign-on is not installed here" in out and realm_runs == [], out)
with open(os.path.join(new_config, "vars.yaml")) as f:
    with_sso = yaml.safe_load(f)
with_sso["install_keycloak"] = True
write(os.path.join(new_config, "vars.yaml"), yaml.safe_dump(with_sso))
status, out, err = run(["run", src, "--only", "signin", "--yes", "--key-file", keyfile], new_base, work2)
record = json.load(open(os.path.join(new_config, "carry-over.json"))) if status == 0 else {}
check("positive: run --only signin shows what the realm brings and that everyone is signed out, carries it, and "
      "records and audits the part",
      status == 0 and "carry: client grafana" in out and "Everyone is signed out" in out
      and realm_runs == [True, False] and "signin" in record and audits[-1][1] == "CARRY_OVER_SIGNIN", out + err)
status, out, err = run(["run", src, "--only", "signin", "--yes", "--key-file", keyfile], new_base, work2)
check("negative: the realm is not carried twice: named again it is refused, saying when it was carried",
      status != 0 and "not carried twice" in out + err and realm_runs == [True, False], out + err)
co.carry_dns = lambda config_dir, old, old_secrets: {"added": [], "listed": []}     # its apply: tested above
status, out, err = run(["run", src, "--yes", "--key-file", keyfile], new_base, work2)
check("positive: ...and a run of every part passes it by", status == 0 and realm_runs == [True, False], out + err)
record = json.load(open(os.path.join(new_config, "carry-over.json"))) if status == 0 else {}
check("positive: the machines part runs last: the plan says it is a list only, the run lists the machine as still "
      "to join, and the part is recorded with nothing carried, and audited",
      "a list only: nothing is made for a machine here" in out and "machines: 1 still to join this domain" in out
      and "left: machine nas (server)" in out and machine_runs[-2:] == [True, False]
      and record.get("machines", {}).get("did") == [] and len(record["machines"].get("listed") or []) == 1
      and audits[-1][1] == "CARRY_OVER_MACHINES", (out + err, record.get("machines")))

shutil.rmtree(tmp, ignore_errors=True)
print("\nall passed" if not FAILED else f"\n{FAILED} FAILED")
sys.exit(1 if FAILED else 0)
