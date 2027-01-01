#!/usr/bin/env python3
"""The carry-over from a bundle (manual 1.3.7.NEW-file): a real bundle of a temporary install in apart mode, made and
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

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))
import fabriclib.backup.make_backup as mb  # noqa: E402
import fabriclib.carryover.carry_dns as cd  # noqa: E402
import fabriclib.carryover.carry_people as cp  # noqa: E402
import fabriclib.carryover.read_source as rs  # noqa: E402
import fabriclib.carryover.run_carry_over_command as rcc  # noqa: E402
from fabriclib.backup.bundle_key_from import bundle_key_from  # noqa: E402
from fabriclib.backup.make_bundle import make_bundle  # noqa: E402
from fabriclib.backup.section_paths import section_paths  # noqa: E402
from fabriclib.backup.sections import ORDER  # noqa: E402
from fabriclib.carryover.carried_settings import carried_settings  # noqa: E402
from fabriclib.carryover.carry_record import read_carry_record, write_carry_record  # noqa: E402
from fabriclib.carryover.check_source import check_source  # noqa: E402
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
     "dns_fabric_own": {"A": [{"name": "fabric", "ip": "10.0.0.2"}], "CNAME": []},
     "dns": {"dynamic_zone_var": {"zone_authority": True,
                                  "A": [{"name": "fabric", "ip": "10.0.0.2"}, {"name": "npm", "ip": "10.0.0.7"},
                                        {"name": "nas", "ip": "10.0.0.20"}],
                                  "CNAME": [{"name": "files", "canonical": "npm"}]}},
     "tsig_keys": [{"name": "acme-npm", "algorithm": "hmac-sha256", "domain": D, "records": ["npm"],
                    "record_types": ["TXT"]},
                   {"name": "ddns-all", "algorithm": "hmac-sha256", "domain": D, "any_name": True}]}
SECRETS = {"ca_password": "the-old-ca-password", "tsig_secrets": {"acme-npm": "QUJD", "ddns-all": "REVG"},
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
folder = os.path.join(tmp, "backups")
mb.kept_plan_subnets = lambda: []
META = dict(mb._meta(old_base, V, "cold"), fabric_version="0.12.0")
FP = cert_fingerprint(pem(b"old-root"))
check("a whole bundle's manifest names the AD domain, the root's fingerprint and the parts it can feed",
      (META.get("ad_domain"), META.get("ca_fingerprint"), META.get("carry_over")) == (f"ad.{D}", FP, list(BUILT))
      and len(FP) == 95, META)
check("a bundle of some sections names no part", "carry_over" not in mb._meta(old_base, V, "online", {"dns"}))


def bundle(meta, kind, secrets_dir=dumps, people=people_dir):
    extra = {"secrets": secrets_dir, "directory": people}
    plan = [(s, section_paths(s, old_base, V), extra.get(s), None) for s in ORDER]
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

# --- the command
audits = []
rcc.write_audit = lambda *a, **k: audits.append(a)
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
for part, word in (("signin", "not built"), ("dns", "once fabric is set up"), ("people", "once fabric is set up"),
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
      and "runs once fabric is set up here" in out and "not built in this release" in out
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
rcc.carry_people = lambda v, path, identity, passwords=True, dry=False: (
    asked_dc.append({"dry": dry, "passwords": passwords, "site": v.get("site_name")})
    or {"added": ["person alice"], "listed": [("alice in directory-admins", "a tier's group is never carried")]})
rcc.sync_grants = lambda v, actor, source, quiet=False: asked_dc.append("grants")
status, out, err = run(["plan", src, "--key-file", keyfile], new_base, work2)
check("positive: on the set-up install the plan shows the dns part, with what is left and why",
      status == 0 and "dns:" in out and "runs before setup, and fabric is set up here" in out, out + err)
check("positive: ...and the people it would add, what it leaves, and that passwords are kept; nothing is made",
      "add: person alice" in out and "alice in directory-admins" in out and "keeps their password" in out
      and asked_dc[-1] == {"dry": True, "passwords": True, "site": asked_dc[-1]["site"]}, out)
# covers: cli:carry-over.run +
status, out, err = run(["run", src, "--only", "people", "--no-passwords", "--yes", "--key-file", keyfile],
                       new_base, work2)
record = json.load(open(os.path.join(new_config, "carry-over.json"))) if status == 0 else {}
check("positive: run --only people --no-passwords carries the people without hashes, compiles the grants, and "
      "records and audits the part",
      status == 0 and asked_dc[-2:] == [{"dry": False, "passwords": False, "site": asked_dc[-2]["site"]}, "grants"]
      and "people" in record and audits[-1][1] == "CARRY_OVER_PEOPLE", out + err)

shutil.rmtree(tmp, ignore_errors=True)
print("\nall passed" if not FAILED else f"\n{FAILED} FAILED")
sys.exit(1 if FAILED else 0)
