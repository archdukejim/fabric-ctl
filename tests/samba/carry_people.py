"""The `samba` suite, the carry-over's people (manual 1.3.7.16.2, 1.3.7.16.3): two real DCs from fabric's image, of
two AD domains. People, an admin's own group, grants, a host group and sudo rules made in the old domain are
exported by the old DC and made again by the new one. Proves: the same names and ids; fields and state; the groups
each is put back into; a tier's group never given; a grant stored again, left when one of its name is here, listed
when it names a group the domain lacks; a host group and its sudo rule made again, a rule made outside fabric's
editor listed; a password carried as its hash signs in at the new domain where it is checked against the hash, and
a wrong one does not; a second run adds nothing; each clash listed with nothing made; no hash carried on request;
the hash in no log.
    sudo python3 tests/samba/carry_people.py          (FABRIC_TEST_KEEP=1 leaves the containers for a look)
"""
import json
import os
import stat
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[0:0] = [os.path.join(REPO, "src"), os.path.dirname(os.path.abspath(__file__)),
                 os.path.join(REPO, "tests", "common")]
import test_run as testrun  # noqa: E402
from fabriclib.carryover.carry_request import carry_request  # noqa: E402
from fabriclib.carryover.dump_people import dump_people, settings_groups  # noqa: E402
from fabriclib.common.errors import ValidationError  # noqa: E402
from fabriclib.directory.run_op import run_op  # noqa: E402
from fabriclib.secrets.random_password import random_password  # noqa: E402
from start_dc import start_dc  # noqa: E402

W = os.path.join(os.environ.get("FABRIC_TEST_OUT", "/tmp/fabric-tests"), "samba-carry-people")
NET_A, NET_B = testrun.name("carry_old_net"), testrun.name("carry_new_net")
OLD, NEW = testrun.name("carry-old-dc"), testrun.name("carry-new-dc")       # per run (manual 3.1.2.6)
PASS = FAIL = 0


def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"PASS {name}", flush=True)
    else:
        FAIL += 1
        print(f"FAIL {name} {str(detail)[:700]}", flush=True)


def cleanup():
    testrun.remove("container", OLD, NEW)     # this run's only
    testrun.remove("network", NET_A, NET_B)


def in_dc(container, code, given=None):
    """Run Python inside a DC as root, what it needs (passwords too) on stdin as JSON; its last line back."""
    res = subprocess.run(["docker", "exec", "-i", "-e", "PYTHONDONTWRITEBYTECODE=1", container, "python3", "-c",
                          "import json, sys; sys.path.insert(0, '/fabric'); G = json.load(sys.stdin)\n" + code],
                         input=json.dumps(given or {}), capture_output=True, text=True)
    return (res.stdout.strip().splitlines() or [res.stderr.strip()[-300:]])[-1]


SAMDB = "from open_samdb import open_samdb; samdb, lp = open_samdb('/data/etc/smb.conf')\n"
# the People page's list, as the console reads it
LIST_PEOPLE = SAMDB + "from list_people import list_people\nprint(json.dumps(list_people(samdb, lp, '')))"
# a sign-in as the person over LDAP, checked against the stored hash (NTLM) or by Kerberos
BIND = """
from samba.credentials import Credentials, DONT_USE_KERBEROS, MUST_USE_KERBEROS
from samba.param import LoadParm
from samba.samdb import SamDB
lp = LoadParm(); lp.load('/data/etc/smb.conf')
c = Credentials(); c.guess(lp); c.set_username(G['user']); c.set_password(G['password'])
c.set_kerberos_state(MUST_USE_KERBEROS if G.get('kerberos') else DONT_USE_KERBEROS)
try:
    SamDB(url='ldap://127.0.0.1', credentials=c, lp=lp).search(base='', scope=0, attrs=['dnsHostName'])
    print('signed-in')
except Exception as e:
    print('refused')
"""


def signs_in(container, user, password, kerberos=False):
    return in_dc(container, BIND, {"user": user, "password": password, "kerberos": kerberos}) == "signed-in"


def attr(container, name, *attrs):
    out = in_dc(container, SAMDB + "import ldb\nr = samdb.search(base=str(samdb.domain_dn()), scope=ldb.SCOPE_SUBTREE,"
                " expression='(sAMAccountName=%s)' % G['name'], attrs=G['attrs'])\n"
                "print(json.dumps({a: [str(x) for x in r[0].get(a, [])] for a in G['attrs']} if r else None))",
                {"name": name, "attrs": list(attrs)})
    return json.loads(out)


cleanup()
old = start_dc(os.path.join(W, "old"), OLD, NET_A, f"{testrun.PREFIX}.48.0/24", f"{testrun.PREFIX}.48.10")
new = start_dc(os.path.join(W, "new"), NEW, NET_B, f"{testrun.PREFIX}.49.0/24", f"{testrun.PREFIX}.49.10",
               ad_domain="corp.test.lan.j-j.family", site="hq")
VO, SO, VN = old["v"], old["secrets"], new["v"]
PW = {"alice": "Al-" + random_password(20), "bob": "Bo-" + random_password(20)}
for uid in ("alice", "bob"):
    run_op(VO, SO, "create_person", {"uid": uid, "first": uid.title(), "last": "Test", "email": f"{uid}@lan.test",
                                     "password": "Ot-" + random_password(20), "gid": 5000, "home_base": "/home",
                                     "shell": "/bin/bash"}, OLD)
    # a password the person chose: set as the DC's root, the way a change at sign-in leaves it
    in_dc(OLD, SAMDB + "samdb.setpassword('(sAMAccountName=%s)' % G['uid'], G['pw'], "
          "force_change_at_next_login=False)\nprint('ok')", {"uid": uid, "pw": PW[uid]})
run_op(VO, SO, "create_group", {"name": "crew", "description": "The crew"}, OLD)
for uid in ("alice", "bob"):
    run_op(VO, SO, "add_group_member", {"group": "crew", "uid": uid}, OLD)
run_op(VO, SO, "set_group_managers", {"name": "crew", "managers": ["alice"], "add": True, "remove": False,
                                      "only_from": "site-lan"}, OLD)
in_dc(OLD, SAMDB + "samdb.add_remove_group_members('directory-admins', ['alice'], add_members_operation=True)\n"
      "samdb.disable_account('(sAMAccountName=bob)')\nimport ldb\n"
      "m = ldb.Message(ldb.Dn(samdb, 'CN=alice,OU=people,' + str(samdb.domain_dn())))\n"
      "m['title'] = ldb.MessageElement('Captain', ldb.FLAG_MOD_REPLACE, 'title'); samdb.modify(m)\nprint('ok')")
GRANT = SAMDB + ("from check_grant import check_grant\nfrom grant_store import read_grant, write_grant\n"
                 "write_grant(samdb, check_grant(samdb, G))\nprint(json.dumps(read_grant(samdb, G['name'])))")
CREW_DESK = {"name": "crew-desks", "description": "the crew at the desktops", "who": ["crew"],
             "where": ["machines-desktops"], "signin": ["keyboard", "remote"], "sudo": ["ALL"]}
made = in_dc(OLD, GRANT, CREW_DESK)
in_dc(OLD, GRANT, {"name": "old-site-desks", "who": ["site-lan"], "where": ["machines-desktops"],
                   "signin": ["keyboard"]})
# a host group of fabric's editor with a sudo rule on it, and a rule made outside the editor (no mark)
run_op(VO, SO, "create_host_group", {"name": "lab"}, OLD)
run_op(VO, SO, "add_sudo_rule", {"name": "crew-restart", "users": ["%crew"], "commands": ["/usr/bin/systemctl"],
                                 "run_as": ["root"], "hosts": "hosts-lab"}, OLD)
in_dc(OLD, SAMDB + "import paths\nsamdb.add({'dn': 'CN=by-hand,' + paths.folder_dn(samdb, 'sudoers'), "
      "'objectClass': 'sudoRole', 'sudoUser': ['alice'], 'sudoCommand': ['/bin/true'], 'sudoHost': ['ALL']})\n"
      "print('ok')")
check("the old domain: alice signs in with her password, and a grant names her group",
      signs_in(OLD, "alice", PW["alice"]) and '"crew"' in made, made)

# --- the export
data = carry_request({"op": "export", "bundles": settings_groups(VO)}, OLD)
people = {p["uid"]: p for p in data["people"]}
alice = people.get("alice") or {}
check("export: the people with their ids, fields and state",
      {"alice", "bob"} <= set(people) and alice.get("uidNumber") and alice["fields"].get("title") == "Captain"
      and alice["fields"].get("email") == "alice@lan.test" and people["bob"]["disabled"] and not alice["disabled"]
      and not alice["must_change"], alice)
check("export: each person's groups with their kinds",
      {(g["name"], g["kind"]) for g in alice.get("groups", [])}
      >= {("crew", "own"), ("site-lan", "fabric"), ("directory-admins", "tier")}, alice.get("groups"))
check("export: the admin's own group with its gid and members; fabric's and the settings' groups are not exported",
      [(g["name"], g["members"]) for g in data["groups"]] == [("crew", ["alice", "bob"])]
      and data["groups"][0]["gid"], data["groups"])
check("export: the grants, the ones every install ships among them",
      {"crew-desks", "old-site-desks", "desktops"} <= {g["name"] for g in data.get("grants", [])}, data.get("grants"))
check("export: the host groups and the sudo rules, each with who made it",
      [g["name"] for g in data.get("host_groups", [])] == ["hosts-lab"] and data["host_groups"][0]["fabric"]
      and {(r["name"], r["kind"]) for r in data.get("sudo_rules", [])} >= {("crew-restart", "fabric"),
                                                                            ("by-hand", "other")},
      (data.get("host_groups"), data.get("sudo_rules")))
check("export: the hash, never the password", len(alice.get("hash", "")) == 24 and PW["alice"] not in json.dumps(data))
dumped = dump_people(VO, os.path.join(W, "dump"), request=lambda req: carry_request(req, OLD))
check("the people file is written root-only, in a root-only folder",
      stat.S_IMODE(os.stat(dumped).st_mode) == 0o600
      and stat.S_IMODE(os.stat(os.path.dirname(dumped)).st_mode) == 0o700
      and json.load(open(dumped))["people"] == data["people"])


def take(given, **more):
    return carry_request({"op": "import", "data": given, "site": VN["site_name"], "gid": 5000,
                          "bundles": settings_groups(VN), **more}, NEW)


READ_GRANT = SAMDB + "from grant_store import read_grant\nprint(json.dumps(read_grant(samdb, G['name'])))"
# --- the import
plan = take(data, dry=True)
check("a plan names what would be added, and makes nothing",
      {"person alice", "person bob", "group crew", "alice in crew", "grant crew-desks", "host group hosts-lab",
       "sudo rule crew-restart"} <= set(plan["added"]) and attr(NEW, "hosts-lab", "cn") is None
      and attr(NEW, "alice", "cn") is None and attr(NEW, "crew", "cn") is None
      and in_dc(NEW, READ_GRANT, {"name": "crew-desks"}) == "null", plan)
did = take(data)
got = attr(NEW, "alice", "uidNumber", "title", "mail", "memberOf", "userAccountControl", "pwdLastSet",
           "unixHomeDirectory", "userPrincipalName") or {}
check("positive: people are made again under the same names and ids, with their fields",
      "person alice" in did["added"] and got.get("uidNumber") == [str(alice["uidNumber"])]
      and got.get("title") == ["Captain"] and got.get("mail") == ["alice@lan.test"]
      and got.get("unixHomeDirectory") == ["/home/alice"], (did, got))
groups = sorted(g.split(",")[0][3:] for g in got.get("memberOf", []))
check("positive: each is in this install's site group and the carried group; the old site's group is not made",
      "site-hq" in groups and "crew" in groups and "site-lan" not in groups, groups)
check("negative: a tier's group is never given, and the list says so",
      "directory-admins" not in groups and any(w == "alice in directory-admins" for w, _ in did["listed"]), did)
crew = attr(NEW, "crew", "gidNumber", "description", "member") or {}
check("positive: the admin's own group with its gid, its description and both members",
      crew.get("gidNumber") == [str(data["groups"][0]["gid"])] and crew.get("description") == ["The crew"]
      and len(crew.get("member", [])) == 2, crew)
kept = in_dc(NEW, SAMDB + "from group_store import read_managers\n"
            "print(json.dumps(read_managers(samdb, 'CN=crew,OU=groups,' + str(samdb.domain_dn()))))")
check("positive: the group's managers are carried; a limit naming a group that was not carried is dropped",
      json.loads(kept) == {"managers": ["alice"], "add": True, "remove": False, "only_from": ""}, kept)
check("positive: an account that was disabled stays disabled",
      int((attr(NEW, "bob", "userAccountControl") or {}).get("userAccountControl", ["0"])[0]) & 2 == 2)
check("positive: the password they know signs in at the new domain (its hash was carried)",
      signs_in(NEW, "alice", PW["alice"]))
check("negative: a wrong password does not", not signs_in(NEW, "alice", "Wr-" + random_password(20)))
check("negative: the disabled account does not sign in with its right password",
      not signs_in(NEW, "bob", PW["bob"]))
check("the password is not due for a change (it was not in the old domain)", got.get("pwdLastSet") not in (["0"], []),
      got.get("pwdLastSet"))
check("Kerberos refuses the carried password until it is set again (1.3.7.16.3: its keys cannot be made from a hash)",
      not signs_in(NEW, "alice", PW["alice"], kerberos=True))
mark = attr(NEW, "alice", "fabricRekeyPending", "objectClass") or {}
listed = {u["uid"]: u.get("rekey") for u in json.loads(in_dc(NEW, LIST_PEOPLE) or "{}").get("users", [])}
check("so the person is marked as having no Kerberos keys yet, and the People page's list says so",
      mark.get("fabricRekeyPending") == ["TRUE"] and "fabricCarried" in mark.get("objectClass", [])
      and listed.get("alice") is True, (mark, listed))
check("everyone carried with a hash is marked (the disabled person too), and nobody else",
      sorted(u for u, on in listed.items() if on) == ["alice", "bob"], listed)
kept = json.loads(in_dc(NEW, READ_GRANT, {"name": "crew-desks"}) or "null") or {}
check("positive: a grant is stored again as it was, on the group carried with it",
      "grant crew-desks" in did["added"] and kept.get("who") == ["crew"] and kept.get("sudo") == ["ALL"]
      and kept.get("signin") == ["keyboard", "remote"] and kept.get("description") == "the crew at the desktops",
      (did, kept))
why = dict(did["listed"])
check("negative: a grant naming a group this domain does not have (the old site's) is listed with why, not stored",
      "no group site-lan" in why.get("grant old-site-desks", "")
      and in_dc(NEW, READ_GRANT, {"name": "old-site-desks"}) == "null", did["listed"])
RULE = SAMDB + ("from list_sudo_rules import list_sudo_rules\n"
                "print(json.dumps({r['name']: r for r in list_sudo_rules(samdb, lp, '')}.get(G['name'])))")
rule = json.loads(in_dc(NEW, RULE, {"name": "crew-restart"}) or "null") or {}
check("positive: a host group of fabric's editor is made again, and its sudo rule with the same people, commands "
      "and host group",
      {"host group hosts-lab", "sudo rule crew-restart"} <= set(did["added"])
      and (attr(NEW, "hosts-lab", "description") or {}).get("description") == ["fabric: a host group (manual 1.6.11.7)"]
      and rule.get("users") == ["%crew"] and rule.get("commands") == ["/usr/bin/systemctl"]
      and rule.get("run_as") == ["root"] and rule.get("host_group") == "hosts-lab" and rule.get("kind") == "fabric",
      (did, rule))
check("negative: a sudo rule made outside fabric's editor is listed, not made; a grant's rule is passed by",
      "outside fabric's editor" in why.get("sudo rule by-hand", "")
      and in_dc(NEW, RULE, {"name": "by-hand"}) == "null"
      and not any(w.startswith("sudo rule grant-") for w in (*did["added"], *why)), did)
check("the grants every install ships are here already: neither added nor listed",
      not any(w in ("grant desktops", "grant server-administrators") for w in (*did["added"], *why)), did)
again = take(data)
check("positive: a second run adds nothing", again["added"] == [], again)
in_dc(NEW, GRANT, dict(CREW_DESK, sudo=[]))
again = take(data)
check("negative: a grant of that name changed here is left as it is, and listed",
      "differs" in dict(again["listed"]).get("grant crew-desks", "") and "grant crew-desks" not in again["added"]
      and json.loads(in_dc(NEW, READ_GRANT, {"name": "crew-desks"}))["sudo"] == [], again)
gone = take(dict(data, sudo_rules=[{"name": "ghosts", "kind": "fabric", "users": ["%nobody-here"],
                                     "commands": ["/bin/true"], "run_as": ["root"], "host_group": ""}]))
check("negative: a sudo rule naming a group this domain does not have is listed with why, not made",
      "no person or group %nobody-here" in dict(gone["listed"]).get("sudo rule ghosts", "")
      and in_dc(NEW, RULE, {"name": "ghosts"}) == "null", gone)
try:
    take(dict(data, grants=[{"who": ["crew"]}]))
    check("negative: grants that are not named records are refused", False)
except ValidationError as e:
    check("negative: grants that are not named records are refused", "grants are not a carry-over's" in str(e), e)

# --- clashes, and no passwords
hash_ = alice["hash"]
clash = {"people": [dict(alice, uid="alice", uidNumber=alice["uidNumber"] + 500),          # the name is taken
                    dict(alice, uid="zed", fields={"first": "Zed", "last": "Test", "email": "zed@lan.test"},
                         groups=[]),                                                        # the uid number is taken
                    dict(alice, uid="mallory", uidNumber=alice["uidNumber"] + 501, groups=[],
                         fields={"first": "Mal", "last": "Test", "email": "alice@lan.test"}),    # the e-mail is taken
                    dict(alice, uid="nonum", uidNumber=None, groups=[], fields={"first": "No", "last": "Num"})],
         "groups": [{"name": "crew", "description": "", "gid": data["groups"][0]["gid"] + 500, "members": [],
                     "managers": {}},
                    {"name": "other", "description": "", "gid": data["groups"][0]["gid"], "members": [],
                     "managers": {}}]}
did = take(clash)
why = dict(did["listed"])
check("negative: a name, a uid number, an e-mail address or a gid that is taken is listed, and nothing is made",
      did["added"] == [] and set(why) == {"person alice", "person zed", "person mallory", "person nonum",
                                          "group crew", "group other"}
      and "uid number" in why["person zed"] and "e-mail" in why["person mallory"] and "gid" in why["group other"]
      and all(attr(NEW, n, "cn") is None for n in ("zed", "mallory", "nonum", "other"))
      and (attr(NEW, "alice", "uidNumber") or {}).get("uidNumber") == [str(alice["uidNumber"])], did)
dave = dict(alice, uid="dave", uidNumber=alice["uidNumber"] + 700, groups=[],
            fields={"first": "Dave", "last": "Test", "email": "dave@lan.test"})
did = take({"people": [dave], "groups": []}, passwords=False)
check("--no-passwords: the person is made, no hash is carried, and the list says to reset the password",
      did["added"] == ["person dave"] and "reset it" in dict(did["listed"]).get("person dave", "")
      and not signs_in(NEW, "dave", PW["alice"])
      and (attr(NEW, "dave", "pwdLastSet") or {}).get("pwdLastSet") == ["0"], did)
listed = {u["uid"]: u.get("rekey") for u in json.loads(in_dc(NEW, LIST_PEOPLE) or "{}").get("users", [])}
check("negative: a person carried without a hash is not marked (the password they set makes the keys)",
      listed.get("dave") is False and (attr(NEW, "dave", "fabricRekeyPending") or {}).get("fabricRekeyPending") == [],
      listed)
try:
    take({"groups": []})
    check("negative: data that is not an export is refused", False)
except ValidationError as exc:
    check("negative: data that is not an export is refused", "not a carry-over's" in str(exc), exc)
logs = "".join(subprocess.run(["docker", "logs", c], capture_output=True, text=True).stdout
               + subprocess.run(["docker", "logs", c], capture_output=True, text=True).stderr for c in (OLD, NEW))
check("the hash and the passwords are in neither DC's log",
      hash_ not in logs and PW["alice"] not in logs and len(logs) > 100)

if not os.environ.get("FABRIC_TEST_KEEP"):
    cleanup()
print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
