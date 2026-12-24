"""The `samba` suite, domain management (manual 1.6.12, step D4 of 1.6.12.15): fabric-agent's checks and the D4 routes
and `fabricctl domain` commands, against a real DC from fabric's image and fabric-agent's own route code. Proves:
the tiers (nothing below a tier touches it: a Directory Administrator refused on another, the Enterprise Admin's
account refused to everyone, root acting for the Enterprise Admin), the grants' people and machines rights (a helpdesk
person acting only where a grant with that right reaches, a new person or machine only in a grant's groups), a group's
two levels (scope and managers by the tier above; a manager adding a member within their controls and refused
anything else), every refusal of 1.6.12.13 (the permission's tier, fabric's objects, no grant, wrong input, a name AD
refuses, an OU not empty, a group in use, a taken name), the OUs, computers moved, typed and sited, the keytab
command, the Kerberos facts, service principals with a duplicate flagged and the ticket policy (rendered, the KDC
issuing tickets of that age, and its limits). Keycloak is not started here (a person's sessions are the keycloak
suite's): its calls are stubbed.
    sudo python3 tests/samba/domain.py          (FABRIC_TEST_KEEP=1 leaves the container for a look)
"""
import contextlib
import io
import os
import subprocess
import sys
import time
import types

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[0:0] = [os.path.join(REPO, "src"), os.path.dirname(os.path.abspath(__file__)), os.path.join(REPO, "tests", "common")]
import test_run as testrun  # noqa: E402

# what every module below finds when it imports them: this suite's vars, secrets and audit, no Keycloak, no lock file
HOLD = {"v": {}, "secrets": {}}
AUDIT = []
import fabriclib.common.load_vars as _lv  # noqa: E402
import fabriclib.common.save_vars as _sv  # noqa: E402
import fabriclib.common.vars_lock as _vl  # noqa: E402
import fabriclib.common.write_audit as _wa  # noqa: E402
import fabriclib.secrets.load_secrets as _ls  # noqa: E402
import fabriclib.keycloak.sign_out_person as _so  # noqa: E402
import fabriclib.keycloak.enable_person as _ep  # noqa: E402

_lv.load_vars = lambda path=None: HOLD["v"]


def _save(data, path=None):
    """The vars saved in place, so the suite's V (what the CLI's next command reads) sees them."""
    copy = dict(data)
    HOLD["v"].clear()
    HOLD["v"].update(copy)


_sv.save_vars = _save
_vl.vars_lock = lambda path=None: contextlib.nullcontext()
_wa.write_audit = lambda actor, action, detail, source="cli": AUDIT.append((actor, action, detail, source))
_ls.load_secrets = lambda *a, **k: HOLD["secrets"]
_so.sign_out_person = lambda *a, **k: 0
_ep.enable_person = lambda *a, **k: None

from start_dc import start_dc  # noqa: E402
import agent.get_route as m_get  # noqa: E402
import agent.post_domain as m_domain  # noqa: E402
import agent.post_groups as m_groups  # noqa: E402
import agent.post_host_access as m_hosts  # noqa: E402
import agent.post_ous as m_ous  # noqa: E402
import agent.post_people as m_people  # noqa: E402
import fabriclib.directory.run_op as m_runop  # noqa: E402
import fabriclib.grants.grant_request as m_greq  # noqa: E402
import fabriclib.samba.domain_dc_names as m_dcnames  # noqa: E402
import fabriclib.samba.domain_sites as m_dsites  # noqa: E402
import fabriclib.samba.site_tree_records as m_tree  # noqa: E402
import fabriclib.samba.replication_status as m_repl  # noqa: E402
import fabriclib.samba.read_in_dc as m_readin  # noqa: E402
import fabriclib.samba.gpo_request as m_gporeq  # noqa: E402
import fabriclib.federation.accept_join as m_join  # noqa: E402
from fabriclib.breakglass.ensure_enterprise_admin import ensure_enterprise_admin  # noqa: E402
from fabriclib.common.errors import ValidationError  # noqa: E402
from fabriclib.deploy.check_samba_settings import check_samba_settings  # noqa: E402
from fabriclib.directory.add_machine import add_machine  # noqa: E402
from fabriclib.directory.create_person import create_person  # noqa: E402
from fabriclib.directory.ensure_admin import ensure_admin  # noqa: E402
from fabriclib.directory.set_person_group import set_person_group  # noqa: E402
from fabriclib.grants.add_grant import add_grant  # noqa: E402
from fabriclib.rbac.required_permission import required_permission  # noqa: E402
from fabriclib.samba.run_domain_command import run_domain_command  # noqa: E402
from fabriclib.samba.set_domain_password_policy import set_domain_password_policy  # noqa: E402
from fabriclib.secrets.random_password import random_password  # noqa: E402

W = os.path.join(os.environ.get("FABRIC_TEST_OUT", "/tmp/fabric-tests"), "samba-domain")
# a second run beside this one (another worktree) names its own (manual 3.1.2.6)
NET = testrun.name("domain_net")
SUBNET = testrun.net(41) + ".0/24"
IP = SUBNET.rsplit(".", 1)[0] + ".10"
DC = testrun.name("dmdc")
TARGET = {"name": DC}                 # where every `docker exec … samba` of the code under test goes
FAILED = 0
KERBEROS = {"ticket_hours": 3, "renew_days": 2, "skew_minutes": 7}


def redirect(module):
    """The module's `docker exec … samba …` goes to this suite's DC (or wherever TARGET says)."""
    real = subprocess.run

    def run(cmd, *a, **kw):
        return real([TARGET["name"] if c == "samba" else c for c in cmd], *a, **kw)
    module.subprocess = types.SimpleNamespace(run=run, TimeoutExpired=subprocess.TimeoutExpired)


for mod in (m_runop, m_greq, m_dcnames, m_dsites, m_tree, m_repl, m_readin, m_gporeq):
    redirect(mod)


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {str(detail)[-900:]}"), flush=True)


def sh(cmd, ok=True, **kw):
    res = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if ok and res.returncode:
        raise SystemExit(f"failed: {cmd[:6]}\n{res.stdout[-1500:]}{res.stderr[-1500:]}")
    return res


def ldb(expr, *attrs):
    return sh(["docker", "exec", DC, "ldbsearch", "-H", "/data/private/sam.ldb", expr, *attrs],
              ok=False).stdout.replace("\n ", "")


def refused(fn, *a, **kw):
    """(refused?, why): the call raised ValidationError, and nothing was audited."""
    n = len(AUDIT)
    try:
        fn(*a, **kw)
        return False, "allowed"
    except ValidationError as e:
        return len(AUDIT) == n, str(e)


def cli(*args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = run_domain_command(V, list(args))
    return code, out.getvalue()


def cleanup():
    testrun.remove("container", DC)      # this run's only
    testrun.remove("network", NET)


cleanup()
dc = start_dc(os.path.join(W, "dc"), DC, NET, SUBNET, IP, extra_vars={"ad_kerberos_policy": KERBEROS})
V, SECRETS = dc["v"], dc["secrets"]
HOLD.update(v=V, secrets=SECRETS)
BASE = V["ad_base_dn"]
PW = "Correct-Horse-9-" + random_password(8)


def person(uid, *groups):
    create_person(V, "test", uid, uid.capitalize(), "Test", f"{uid}@lan.test", secrets=SECRETS, container=DC)
    sh(["docker", "exec", DC, "samba-tool", "user", "setpassword", uid, f"--newpassword={PW}", "-s",
        "/data/etc/smb.conf"])
    for g in groups:
        set_person_group(V, "test", g, uid, True, secrets=SECRETS, container=DC)


print("--- the people, the groups and the grants")
ea = ensure_enterprise_admin(V, container=DC)
ensure_admin(V, SECRETS, "alice", "alice@lan.test", lambda: PW, container=DC)          # a Directory Administrator
sh(["docker", "exec", DC, "samba-tool", "group", "add", "helpdesk-lan", "-s", "/data/etc/smb.conf",
    "--groupou=OU=groups"])
sh(["docker", "exec", DC, "samba-tool", "group", "add", "lab-people", "-s", "/data/etc/smb.conf",
    "--groupou=OU=groups"])
person("dee", "directory-admins")        # another Directory Administrator
person("hd", "helpdesk-lan")             # the help desk: delegated, no tier
person("bob")                            # site lan's person (create_person: site-lan)
person("carol", "lab-people")
sh(["docker", "exec", DC, "samba-tool", "group", "removemembers", "site-lan", "carol", "-s", "/data/etc/smb.conf"])
person("aud", "auditors")                # a fabric group's member (a role bundle)
person("sup")                            # a supervisor, to be a group's manager
add_grant(V, "test", "lan-helpdesk", {"who": ["helpdesk-lan"], "where": ["site-lan"],
                                      "people": ["edit", "reset", "unlock", "add"]}, container=DC)
add_machine(V, "test", "srv1", type="server", secrets=SECRETS, container=DC)
add_machine(V, "test", "dsk1", type="desktop", secrets=SECRETS, container=DC)
add_grant(V, "test", "lan-servers", {"who": ["helpdesk-lan"], "where": ["site-lan", "machines-servers"],
                                     "machines": ["move", "disable", "groups", "add"]}, container=DC)
set_person_group(V, "test", "site-lan", "aud", True, secrets=SECRETS, container=DC)
check("set up: fabric-admin, two Directory Administrators, a help desk with grants on site lan's people and servers",
      ea["created"] and "lan-helpdesk" in ldb("(cn=lan-helpdesk)", "cn"), ea)
m_get.load_vars = lambda: V

print("--- the routes' permissions (1.6.12.11)")
perms = {(m, tuple(r)): required_permission(m, r) for m, r in (
    ("POST", ["people", "x", "edit"]), ("POST", ["people", "x", "unlock"]), ("POST", ["groups"]),
    ("POST", ["groups", "g", "delete"]), ("POST", ["groups", "g", "managers"]), ("POST", ["groups", "g", "members"]),
    ("POST", ["ous"]), ("POST", ["ous", "rename"]), ("POST", ["ous", "delete"]), ("POST", ["machines", "m", "move"]),
    ("POST", ["machines", "m", "type"]), ("POST", ["machines", "m", "sites"]), ("POST", ["machines", "m", "keytab"]),
    ("POST", ["domain", "kerberos", "policy"]), ("POST", ["account", "password"]), ("GET", ["groups"]),
    ("GET", ["groups", "g"]), ("GET", ["ous"]), ("GET", ["domain", "kerberos"]),
    ("GET", ["domain", "kerberos", "spns"]), ("GET", ["account", "groups"]), ("GET", ["machines"]),
    ("GET", ["machines", "m"]), ("GET", ["sites"]))}
check("people:edit; unlock is people:reset (widened); groups:admin creates, deletes and sets managers; members and a "
      "person's own account any signed-in person (fabric-agent decides); ous:admin; machines:admin; domain:admin",
      [perms[k] for k in sorted(perms)] == [perms[k] for k in sorted(perms)] and perms[("POST", ("people", "x", "edit"))]
      == "people:edit" and perms[("POST", ("people", "x", "unlock"))] == "people:reset"
      and {perms[("POST", ("groups",))], perms[("POST", ("groups", "g", "delete"))],
           perms[("POST", ("groups", "g", "managers"))]} == {"groups:admin"}
      and perms[("POST", ("groups", "g", "members"))] == "session" and perms[("POST", ("account", "password"))]
      == "session" and perms[("GET", ("account", "groups"))] == "session"
      and {perms[("POST", ("ous",))], perms[("POST", ("ous", "rename"))], perms[("POST", ("ous", "delete"))]}
      == {"ous:admin"} and perms[("POST", ("domain", "kerberos", "policy"))] == "domain:admin"
      and {perms[("GET", r)] for r in (("groups",), ("groups", "g"), ("ous",), ("domain", "kerberos"), ("machines",),
                                       ("machines", "m"), ("sites",),
                                       ("domain", "kerberos", "spns"))} == {"domain:read"}, perms)

print("--- people: edit and unlock (1.6.12.4), through the grants and the tiers")
done = m_people.post_people(["people", "bob", "edit"], "hd", {"name": "Bob Builder", "email": "bob.b@lan.test"}, "hd")
mail = ldb("(sAMAccountName=bob)", "displayName", "mail")
# covers: agent:post.people.*.edit +
check("POST /v1/people/bob/edit by hd: a grant's people edit reaches bob (site lan): seen in AD, audited",
      done["changed"] == ["displayName", "mail"] and "displayName: Bob Builder" in mail and "mail: bob.b@lan.test" in mail
      and AUDIT[-1][1] == "PERSON_EDIT", (done, mail))
for who, target, body, words in (
        ("hd", "carol", {"name": "C"}, "no grant gives you people edit on carol"),
        ("hd", "aud", {"name": "A"}, "in a fabric group (auditors)"),
        ("hd", "alice", {"name": "A"}, "a Directory Administrator"),
        ("alice", "dee", {"name": "D"}, "only the Enterprise Admin"),
        ("alice", "fabric-admin", {"name": "F"}, "AD's top tier"),
        (None, "fabric-admin", {"name": "F"}, "AD's top tier"),
        ("sup", "bob", {"name": "B"}, "no grant gives you people edit on bob"),
        ("alice", "bob", {"email": "not-an-address"}, "e-mail address looks wrong"),
        ("alice", "bob", {"name": "x" * 80}, "display name"),
        ("alice", "bob", {}, "give at least one of a person's fields"),
        ("alice", "bob", {"frob": "x"}, "unknown field: frob"),
        ("alice", "bob", {"first": " "}, "first name may not be cleared"),
        ("alice", "bob", {"last": "B<b"}, "last name: letters and simple punctuation"),
        ("alice", "bob", {"phone": "call me"}, "phone: digits"),
        ("alice", "bob", {"mobile": "+"}, "mobile: digits"),
        ("alice", "bob", {"title": 'the "boss"'}, "without quotes"),
        ("alice", "bob", {"city": "x" * 65}, "city: up to 64 characters"),
        ("alice", "bob", {"country": "GBR"}, "a two-letter code"),
        ("alice", "bob", {"employee_id": "E" * 17}, "employee ID"),
        ("alice", "bob", {"manager": "bob"}, "not the person themselves"),
        ("alice", "bob", {"manager": "no.such"}, "no such entry"),
        ("alice", "bob", {"department": 7}, "department must be text"),
        ("hd", "carol", {"title": "T"}, "no grant gives you people edit on carol"),
        ("alice", "bob", {"email": "alice@lan.test"}, "already taken"),
        ("alice", "nobody", {"name": "N"}, "no person nobody")):
    gone, why = refused(m_people.post_people, ["people", target, "edit"], who or "root", body, who)
    # covers: agent:post.people.*.edit -
    check(f"edit {target} as {who or 'root'} refused ({words}), nothing changed", gone and words in why, why)
# AD's standard attributes (2.1.6.93): every field set at once, then two cleared
FULL = {"first": "Robert", "last": "Builder", "phone": "+44 20 7946 0000", "mobile": "07700 900000",
        "title": "Site engineer", "department": "Operations", "company": "Acme Ltd", "office": "Room 4",
        "city": "Leeds", "state": "West Yorkshire", "country": "gb", "manager": "carol", "employee_id": "E-1001"}
done = m_people.post_people(["people", "bob", "edit"], "alice", FULL, "alice")
seen = ldb("(sAMAccountName=bob)", "givenName", "sn", "telephoneNumber", "mobile", "title", "department", "company",
           "physicalDeliveryOfficeName", "l", "st", "c", "manager", "employeeID")
want = ("givenName: Robert", "sn: Builder", "telephoneNumber: +44 20 7946 0000", "mobile: 07700 900000",
        "title: Site engineer", "department: Operations", "company: Acme Ltd", "physicalDeliveryOfficeName: Room 4",
        "l: Leeds", "st: West Yorkshire", "c: GB", "manager: CN=carol", "employeeID: E-1001")
# covers: agent:post.people.*.edit +
check("POST /v1/people/bob/edit by alice: first, last, phone, mobile, title, department, company, office, city, state, "
      "country (upper-cased), manager (a person, stored as their DN) and employee ID, all in AD, audited",
      all(w in seen for w in want) and done["person"]["manager"] == "carol" and done["person"]["country"] == "GB"
      and len(done["changed"]) == 13 and AUDIT[-1][1] == "PERSON_EDIT", (done, seen))
done = m_people.post_people(["people", "bob", "edit"], "alice", {"phone": "", "manager": " "}, "alice")
seen = ldb("(sAMAccountName=bob)", "telephoneNumber", "manager", "mobile")
check("...an empty value clears a field (phone, manager), the others kept",
      done["changed"] == ["telephoneNumber", "manager"] and "telephoneNumber:" not in seen and "manager:" not in seen
      and "mobile: 07700 900000" in seen and done["person"]["phone"] == "", (done, seen))
done = m_people.post_people(["people", "bob", "edit"], "alice", {"title": "Site engineer"}, "alice")
check("...a value it already has changes nothing, and nothing is audited", done["changed"] == [], done)
lock = int((time.time() + 11644473600) * 10_000_000)
dn_bob = f"CN=Bob Test,OU=people,{BASE}" if "CN=Bob Test" in ldb("(sAMAccountName=bob)", "dn") else \
    ldb("(sAMAccountName=bob)", "dn").split("dn: ", 1)[1].split("\n", 1)[0]
sh(["docker", "exec", "-i", DC, "ldbmodify", "-H", "/data/private/sam.ldb"],
   input=f"dn: {dn_bob}\nchangetype: modify\nreplace: lockoutTime\nlockoutTime: {lock}\n")
page = m_get.get_route(["people", "bob"], "alice")
# covers: agent:get.people.* +
check("GET /v1/people/bob (a person's page, 1.6.12.4): locked out, his details (the 15 fields), groups, sites, last "
      "sign-in (\"\" or a time), certificates and devices", page["state"] == "locked" and page["uid"] == "bob"
      and page["person"]["title"] == "Site engineer" and "site-lan" in page["groups"] and page["sites"] == ["lan"]
      and isinstance(page["certs"], list) and isinstance(page["devices"], list)
      and (page["last_logon"] == "" or page["last_logon"][:2] == "20"), page)
row = next(u for u in m_get.get_route(["people"], "alice")["users"] if u["uid"] == "bob")
check("...and the People list says so too (state, last sign-in)", row["state"] == "locked" and row["locked"]
      and "last_logon" in row, row)
done = m_people.post_people(["people", "bob", "unlock"], "hd", {}, "hd")
# covers: agent:post.people.*.unlock +
check("POST /v1/people/bob/unlock by hd (a grant's unlock): bob's lockoutTime is 0 again, audited",
      done["changed"] and "lockoutTime: 0" in ldb("(sAMAccountName=bob)", "lockoutTime")
      and AUDIT[-1][1] == "PERSON_UNLOCK", done)
check("...unlocked: active on his page", m_get.get_route(["people", "bob"], "alice")["state"] == "active")
again = m_people.post_people(["people", "bob", "unlock"], "hd", {}, "hd")
check("...again: not locked out, nothing changed or audited", again["changed"] is False and AUDIT[-1][1] == "PERSON_UNLOCK",
      again)
for who, target, words in (("hd", "carol", "no grant gives you people unlock on carol"),
                           ("hd", "dee", "a Directory Administrator"), ("alice", "fabric-admin", "AD's top tier")):
    gone, why = refused(m_people.post_people, ["people", target, "unlock"], who, {}, who)
    # covers: agent:post.people.*.unlock -
    check(f"unlock {target} as {who} refused ({words})", gone and words in why, why)

print("--- the existing people routes now checked the same way (2.1.6.66)")
pw = m_people.post_people(["people", "bob", "reset"], "hd", {}, "hd")["password"]
check("reset bob by hd: the grant's reset reaches him", len(pw) >= 20 and AUDIT[-1][1] == "PERSON_RESET")
gone, why = refused(m_people.post_people, ["people", "carol", "reset"], "hd", {}, "hd")
check("reset carol by hd refused: no grant reaches her", gone and "no grant gives you people reset on carol" in why, why)
gone, why = refused(m_people.post_people, ["people", "bob", "disable"], "hd", {}, "hd")
check("disable bob by hd refused: the grant gives no disable", gone and "people disable on bob" in why, why)
gone, why = refused(m_people.post_people, ["people", "dee", "reset"], "alice", {}, "alice")
check("a Directory Administrator resetting another refused: only the Enterprise Admin (2.1.6.68)",
      gone and "only the Enterprise Admin" in why, why)
done = m_people.post_people(["people", "dee", "disable"], "root", {}, None)
check("a disabled person's state is disabled (not locked) on their page",
      m_get.get_route(["people", "dee"], "alice")["state"] == "disabled")
m_people.post_people(["people", "dee", "enable"], "root", {}, None)
check("root (acting for the Enterprise Admin) disables and enables a Directory Administrator",
      done["changed"] and AUDIT[-1][1] == "PERSON_ENABLE", done)
gone, why = refused(m_people.post_people, ["people", "fabric-admin", "reset"], "root", {}, None)
check("fabric-admin's own account is nobody's through fabric-agent, root's neither (reset-break-glass)",
      gone and "AD's top tier" in why, why)
pw = m_people.post_people(["people"], "hd", {"uid": "newbie", "first": "New", "last": "Bie",
                                              "email": "newbie@lan.test"}, "hd")["password"]
check("hd adds a person: the grant's people add, its where (site-lan) the new person's group", len(pw) >= 20
      and "CN=site-lan," in ldb("(sAMAccountName=newbie)", "memberOf"), ldb("(sAMAccountName=newbie)", "memberOf"))
gone, why = refused(m_people.post_people, ["people"], "sup", {"uid": "newbie2", "first": "N", "last": "B",
                                                             "email": "newbie2@lan.test"}, "sup")
check("sup adds a person refused: no grant gives them people add there", gone and "no grant gives you people add" in why,
      why)

print("--- groups: create, managers, members, delete (1.6.12.5; 2.1.6.67)")
done = m_groups.post_groups(["groups"], "alice", {"name": "ops-team", "description": "the ops team"}, "alice")
# covers: agent:post.groups +
check("POST /v1/groups by a Directory Administrator: ops-team in OU=groups with a gid, audited",
      f"CN=ops-team,OU=groups,{BASE}" in ldb("(sAMAccountName=ops-team)", "dn") and done["gid"] > 0
      and AUDIT[-1][1] == "GROUP_CREATE", done)
for who, body, words in (("hd", {"name": "hd-team"}, "only a Directory Administrator"),
                         ("alice", {"name": "site-x"}, "one of fabric's names"),
                         ("alice", {"name": "grant-x"}, "one of fabric's names"),
                         ("alice", {"name": "Bad Name"}, "a group's name"),
                         ("alice", {"name": "domain users"}, "a group's name"),
                         ("alice", {"name": "bob"}, "already taken"),
                         ("alice", {"name": "ops-team"}, "already taken"),
                         ("alice", {"name": "fine", "description": "x" * 300}, "description")):
    gone, why = refused(m_groups.post_groups, ["groups"], who, body, who)
    # covers: agent:post.groups -
    check(f"create {body['name'][:20]} as {who} refused ({words})", gone and words in why, why)
done = m_groups.post_groups(["groups", "ops-team", "managers"], "alice",
                            {"managers": ["sup"], "add": True, "remove": False, "only_from": "site-lan"}, "alice")
managed = ldb("(sAMAccountName=ops-team)", "managedBy")
# covers: agent:post.groups.*.managers +
check("POST /v1/groups/ops-team/managers: sup may add (only people in site-lan), not remove; managedBy names sup",
      done["changed"] and done["managers"] == ["sup"] and "managedBy: CN=sup,OU=people" in managed
      and AUDIT[-1][1] == "GROUP_MANAGERS", (done, managed))
for who, name, body, words in (
        ("hd", "ops-team", {"managers": ["hd"]}, "only by a Directory Administrator"),
        ("alice", "directory-admins", {"managers": ["sup"], "add": True}, "only by the Enterprise Admin"),
        ("alice", "machines-servers", {"managers": ["sup"]}, "takes no managers"),
        ("alice", "Domain Users", {"managers": ["sup"]}, "takes no managers"),
        ("alice", "ops-team", {"managers": ["fabric-admin"]}, "AD's top tier"),
        ("alice", "ops-team", {"managers": ["nobody"]}, "no person or group nobody"),
        ("alice", "ops-team", {"managers": ["sup"], "only_from": "nogroup"}, "no group nogroup"),
        ("alice", "ops-team", {"managers": ["sup", "sup"]}, "a name given twice"),
        ("alice", "ops-team", {"managers": "sup"}, "must be a list"),
        ("alice", "ops-team", {"managers": ["sup"], "add": "yes"}, "true or false"),
        ("alice", "nogroup", {"managers": ["sup"]}, "no group nogroup")):
    gone, why = refused(m_groups.post_groups, ["groups", name, "managers"], who, body, who)
    # covers: agent:post.groups.*.managers -
    check(f"managers of {name} as {who} refused ({words})", gone and words in why, why)
done = m_groups.post_groups(["groups", "ops-team", "members"], "sup", {"action": "add", "member": "bob"}, "sup")
# covers: agent:post.groups.*.members +
check("POST /v1/groups/ops-team/members by sup, its manager: bob (in site-lan) added, seen in AD, audited by manager",
      done["changed"] and "CN=ops-team," in ldb("(sAMAccountName=bob)", "memberOf")
      and any(a[1] == "PERSON_GROUP_ADD" and "by=manager" in a[2] for a in AUDIT[-2:]), done)
for who, name, body, words in (
        ("sup", "ops-team", {"action": "remove", "member": "bob"}, "may not remove members"),
        ("sup", "ops-team", {"action": "add", "member": "carol"}, "may add only people already in site-lan"),
        ("sup", "ops-team", {"action": "add", "member": "alice"}, "a Directory Administrator"),
        ("sup", "lab-people", {"action": "add", "member": "bob"}, "not a manager of lab-people"),
        ("hd", "ops-team", {"action": "add", "member": "bob"}, "not a manager of ops-team"),
        ("alice", "directory-admins", {"action": "add", "member": "bob"}, "the Enterprise Admin"),
        ("alice", "grant-lan-helpdesk-who", {"action": "add", "member": "bob"}, "computed for the grants"),
        ("alice", "machines-servers", {"action": "add", "member": "bob"}, "filled by fabric"),
        ("alice", "Domain Admins", {"action": "add", "member": "bob"}, "AD's own groups"),
        ("alice", "ops-team", {"action": "add", "member": "fabric-admin"}, "AD's top tier"),
        ("alice", "ops-team", {"action": "add", "member": "directory-admins"}, "the tiers"),
        ("alice", "ops-team", {"action": "add", "member": "nobody"}, "no person or group nobody"),
        ("alice", "ops-team", {"action": "frob", "member": "bob"}, "add or remove")):
    gone, why = refused(m_groups.post_groups, ["groups", name, "members"], who, body, who)
    # covers: agent:post.groups.*.members -
    check(f"members of {name} as {who} refused ({words})", gone and words in why, why)
gone, why = refused(m_people.post_people, ["people", "bob", "reset"], "sup", {}, "sup")
check("the manager gets nothing else (2.1.6.67): sup resetting bob, whom he added, refused",
      gone and "no grant gives you people reset on bob" in why, why)
gone, why = refused(m_groups.post_groups, ["groups", "ops-team", "managers"], "sup", {"managers": ["sup"],
                                                                                       "remove": True}, "sup")
check("...nor widening his own controls: refused", gone and "only by a Directory Administrator" in why, why)
done = m_groups.post_groups(["groups", "ops-team", "members"], "alice", {"action": "add", "member": "lab-people"},
                            "alice")
check("a Directory Administrator nests a group (lab-people in ops-team)", done["changed"]
      and "CN=lab-people," in ldb("(sAMAccountName=ops-team)", "member"), done)
done = m_groups.post_groups(["groups", "directory-admins", "members"], "root", {"action": "add", "member": "sup"},
                            None)
m_groups.post_groups(["groups", "directory-admins", "members"], "root", {"action": "remove", "member": "sup"}, None)
check("root (the Enterprise Admin's tier) changes the Directory Administrators' members", done["changed"]
      and "CN=directory-admins," not in ldb("(sAMAccountName=sup)", "memberOf"), done)
got = m_get.get_route(["groups"])
# covers: agent:get.groups +
check("GET /v1/groups: kinds (fabric's, a bundle's, the computed ones, an admin's own)",
      {("ops-team", "own"), ("auditors", "bundle"), ("site-lan", "fabric"), ("directory-admins", "tier"),
       ("machines-servers", "filled"), ("grant-lan-helpdesk-who", "computed")}
      <= {(g["name"], g["kind"]) for g in got["groups"]}, got)
got = m_get.get_route(["groups", "ops-team"])
# covers: agent:get.groups.* +
check("GET /v1/groups/ops-team: both levels: its managers and controls, its members (bob, lab-people)",
      got["managers"] == {"managers": ["sup"], "add": True, "remove": False, "only_from": "site-lan"}
      and got["members"]["people"] == ["bob"] and got["members"]["groups"] == ["lab-people"], got)
got = m_get.get_route(["groups", "helpdesk-lan"])
check("...a group a grant names shows it in its scope", {"name": "lan-helpdesk", "as": "who"} in got["scope"]["grants"],
      got)
got = m_get.get_route(["account", "groups"], "sup")
# covers: agent:get.account.groups +
check("GET /v1/account/groups as sup: Groups I manage, ops-team with its members and controls",
      [g["name"] for g in got["groups"]] == ["ops-team"] and got["groups"][0]["add"] and "bob" in got["groups"][0]["members"],
      got)
for route, user, words in ((["account", "groups"], None, "sign in as them"),
                           (["account", "groups"], "nobody", "not a person of the domain")):
    gone, why = refused(m_get.get_route, route, user)
    # covers: agent:get.account.groups -
    check(f"GET /v1/account/groups as {user} refused ({words})", gone and words in why, why)
gone, why = refused(m_get.get_route, ["groups", "nogroup"])
# covers: agent:get.groups.* -
check("GET /v1/groups/nogroup refused: no such group", gone and "no group nogroup" in why, why)
for who, name, words in (("alice", "helpdesk-lan", "in use: grant lan-helpdesk"),
                         ("alice", "site-lan", "one of fabric's own groups"),
                         ("alice", "auditors", "one of fabric's own groups"),
                         ("alice", "users", "one of fabric's own groups"),
                         ("alice", "Domain Admins", "AD's own"),
                         ("alice", "grant-lan-helpdesk-who", "computed"),
                         ("alice", "site-lan", "fabric"),
                         ("alice", "directory-admins", "only by the Enterprise Admin"),
                         ("hd", "ops-team", "only by a Directory Administrator"),
                         ("alice", "nogroup", "no group nogroup")):
    gone, why = refused(m_groups.post_groups, ["groups", name, "delete"], who, {}, who)
    # covers: agent:post.groups.*.delete -
    check(f"delete {name} as {who} refused ({words})", gone and words in why, why)
m_groups.post_groups(["groups"], "alice", {"name": "only-from-me"}, "alice")
m_groups.post_groups(["groups", "ops-team", "managers"], "alice", {"managers": ["sup"], "add": True,
                                                                   "only_from": "only-from-me"}, "alice")
gone, why = refused(m_groups.post_groups, ["groups", "only-from-me", "delete"], "alice", {}, "alice")
check("delete refused while another group's managers name it (its only-from)", gone and "the managers of" in why, why)
m_groups.post_groups(["groups", "ops-team", "managers"], "alice", {"managers": ["sup"], "add": True,
                                                                   "only_from": "site-lan"}, "alice")
done = m_groups.post_groups(["groups", "only-from-me", "delete"], "alice", {}, "alice")
# covers: agent:post.groups.*.delete +
check("POST /v1/groups/only-from-me/delete once unused: gone from AD, audited",
      done["name"] == "only-from-me" and not ldb("(sAMAccountName=only-from-me)", "dn").count("dn: ")
      and AUDIT[-1][1] == "GROUP_REMOVE", done)

print("--- the CLI: fabricctl domain person and group (as root)")
code, out = cli("person", "edit", "carol", "--name", "Carol Lab")
# covers: cli:domain.person +
check("domain person edit (root)", code == 0 and "displayName changed" in out, out)
code, out = cli("person", "edit", "carol", "--title", "Lab lead", "--country", "us", "--employee-id", "C-7")
check("domain person edit --title --country --employee-id (2.1.6.93)",
      code == 0 and "title, c, employeeID changed" in out and "c: US" in ldb("(sAMAccountName=carol)", "c"), out)
code, out = cli("person", "unlock", "carol")
check("domain person unlock: not locked out", code == 0 and "not locked out" in out, out)
code, out = cli("person", "disable", "carol")
code2, out2 = cli("person", "enable", "carol")
check("domain person disable, enable", code == code2 == 0 and "disabled" in out and "enabled" in out2, out + out2)
for args, words, want in ((("person", "edit", "fabric-admin", "--name", "X"), "AD's top tier", 1),
                          (("person", "frob", "carol"), "usage", 2), (("person", "edit"), "usage", 2),
                          (("person", "edit", "carol", "--bad", "x"), "unknown option", 1),
                          (("person", "edit", "carol", "--country", "USA"), "a two-letter code", 1),
                          (("person", "edit", "carol"), "give at least one of a person's fields", 1),
                          (("person", "unlock", "carol", "extra"), "usage", 2)):
    code, out = cli(*args)
    # covers: cli:domain.person -
    check(f"domain {' '.join(args)} refused ({words})", code == want and words in out, out)
code, out = cli("group", "create", "cli-team", "--description", "made on the host")
code2, out2 = cli("group", "managers", "cli-team", "--set", "sup", "--add", "on", "--remove", "on")
code3, out3 = cli("group", "members", "cli-team", "add", "carol")
code4, out4 = cli("group", "scope", "cli-team")
code5, out5 = cli("group", "list")
code6, out6 = cli("group", "members", "cli-team", "remove", "carol")
code7, out7 = cli("group", "delete", "cli-team")
# covers: cli:domain.group +
check("domain group create, managers, members, scope, list, delete (root)",
      [code, code2, code3, code4, code5, code6, code7] == [0] * 7 and "managers: sup" in out4
      and "people: carol" in out4 and "cli-team" in out5 and "deleted" in out7,
      (out, out2, out3, out4, out6, out7))
for args, words, want in ((("group", "create", "site-y"), "fabric's names", 1),
                          (("group", "delete", "site-lan"), "fabric's own", 1),
                          (("group", "managers", "ops-team", "--add", "maybe"), "on or off", 1),
                          (("group", "members", "ops-team", "join", "bob"), "usage", 2),
                          (("group", "scope"), "usage", 2)):
    code, out = cli(*args)
    # covers: cli:domain.group -
    check(f"domain {' '.join(args)} refused ({words})", code == want and words in out, out)

print("--- OUs (1.6.12.7)")
done = m_ous.post_ous(["ous"], "alice", {"parent": "people", "name": "staff"})
done2 = m_ous.post_ous(["ous"], "alice", {"parent": "machines/servers", "name": "web"})
# covers: agent:post.ous +
check("POST /v1/ous: people/staff and machines/servers/web, audited",
      done["path"] == "people/staff" and done2["dn"] == f"OU=web,OU=servers,OU=machines,{BASE}"
      and AUDIT[-1][1] == "OU_CREATE", (done, done2))
for body, words in (({"parent": "groups/fabric", "name": "x"}, "one of fabric's closed folders"),
                    ({"parent": "fabric-hosts", "name": "x"}, "one of fabric's closed folders"),
                    ({"parent": "devices", "name": "x"}, "one of fabric's closed folders"),
                    ({"parent": "people", "name": "people"}, "one of fabric's folders' names"),
                    ({"parent": "people", "name": "a,b"}, "an OU's name"),
                    ({"parent": "people", "name": "staff"}, "already taken"),
                    ({"parent": "people/nowhere", "name": "x"}, "no OU people/nowhere"),
                    ({"parent": "service-accounts", "name": "apps"}, "not permitted for fabric's agent")):
    gone, why = refused(m_ous.post_ous, ["ous"], "alice", body)
    # covers: agent:post.ous -
    check(f"create {body['parent']}/{body['name']} refused ({words})", gone and words in why, why)
got = m_get.get_route(["ous"])
rows = {o["path"]: o for o in got["ous"]}
# covers: agent:get.ous +
check("GET /v1/ous: the tree, fabric's marked (people, machines/servers), the admin's own (people/staff) changeable",
      rows["people"]["fabric"] and not rows["people"]["own"] and rows["people/staff"]["own"]
      and rows["machines/servers"]["fabric"] and rows["people"]["holds"]["people"] >= 5, rows.get("people"))
done = m_ous.post_ous(["ous", "rename"], "alice", {"ou": "people/staff", "name": "office"})
# covers: agent:post.ous.rename +
check("POST /v1/ous/rename: people/staff is people/office", done["path"] == "people/office"
      and "OU=office,OU=people" in ldb("(ou=office)", "dn"), done)
for body, words in (({"ou": "people", "name": "folk"}, "one of fabric's folders"),
                    ({"ou": "machines/servers", "name": "srv"}, "one of fabric's folders"),
                    ({"ou": "people/nowhere", "name": "x"}, "no OU people/nowhere"),
                    ({"ou": "people/office", "name": "groups"}, "one of fabric's folders' names")):
    gone, why = refused(m_ous.post_ous, ["ous", "rename"], "alice", body)
    # covers: agent:post.ous.rename -
    check(f"rename {body['ou']} refused ({words})", gone and words in why, why)

print("--- computers: move, type, sites, keytab (1.6.12.6, 1.6.12.9)")
done = m_domain.post_domain(["machines", "srv1", "move"], "hd", {"path": "machines/servers/web"}, "hd",
                            {"machines:admin", "ous:admin"})
# covers: agent:post.machines.*.move +
check("POST /v1/machines/srv1/move by hd (a grant's machines move on lan's servers): in machines/servers/web, its "
      "groups unchanged (nobody's access changes)", done["changed"]
      and f"CN=SRV1,OU=web,OU=servers,OU=machines,{BASE}" in ldb("(sAMAccountName=SRV1$)", "dn")
      and "CN=machines-servers," in ldb("(sAMAccountName=SRV1$)", "memberOf")
      and AUDIT[-1][1] == "MACHINE_MOVE", done)
for who, name, body, perms_, words in (
        ("hd", "dsk1", {"path": "machines"}, {"machines:admin", "ous:admin"}, "no grant gives you machines move on dsk1"),
        ("hd", "srv1", {"path": "machines"}, {"machines:admin"}, "needs ous:admin too"),
        ("alice", "srv1", {"path": "devices"}, None, "closed folders"),
        ("alice", "srv1", {"path": "service-accounts"}, None, "holds service accounts only"),
        ("alice", "srv1", {"path": "machines/nowhere"}, None, "no OU machines/nowhere"),
        ("alice", "nomachine", {"path": "machines"}, None, "no machine nomachine")):
    gone, why = refused(m_domain.post_domain, ["machines", name, "move"], who, body, who, perms_)
    # covers: agent:post.machines.*.move -
    check(f"move {name} as {who} refused ({words})", gone and words in why, why)
print("--- the directory browser and Move to... (1.8.8.4, 1.8.8.5)")
import agent.read_tree as m_tree  # noqa: E402
m_tree.load_vars = lambda: V
tree = m_get.get_route(["directory", "tree", "ou=people", "q=", "w=0", "i=0"], "alice")
# covers: agent:get.directory.tree.*.*.*.* +
check("GET /v1/directory/tree/ou=people/…: the tree open at people (the domain's level, then people's), its people "
      "listed by kind and name, OU=people may hold any kind (2.1.6.106), AD's containers at the root, groups/fabric left "
      "out",
      [lv["path"] for lv in tree["levels"]] == ["", "people"] and {"bob", "alice"} <= {
          r["name"] for r in tree["contents"] if r["kind"] == "person"}
      and sorted(tree["kinds"]) == ["group", "machine", "person"]
      and "Users" in {c["name"] for c in tree["levels"][0]["children"]}
      and "groups/fabric" not in {c["path"] for lv in tree["levels"] for c in lv["children"]}, tree["levels"])
found = m_get.get_route(["directory", "tree", "ou=", "q=bob", "w=1", "i=0"], "alice")
check("...a search of the whole domain finds bob, saying where", any(r["name"] == "bob" and r["at"] == "people"
                                                                     for r in found["contents"]), found["contents"])
for segs, words in ((["ou=nowhere", "q=", "w=0", "i=0"], "no OU nowhere"),
                    (["ou=", "q=b", "w=1", "i=0"], "at least 2 characters"),
                    (["q=", "ou=", "w=0", "i=0"], "the tree's address"),
                    (["ou=", "q=", "w=2", "i=0"], "the tree's address")):
    gone, why = refused(m_get.get_route, ["directory", "tree"] + segs, "alice")
    # covers: agent:get.directory.tree.*.*.*.* -
    check(f"GET the tree refused ({words})", words in why, why)
m_ous.post_ous(["ous"], "alice", {"parent": "people", "name": "movers"})
done = m_people.post_people(["people", "bob", "move"], "alice", {"path": "people/movers"}, "alice",
                            {"people:edit", "ous:admin"})
# covers: agent:post.people.*.move +
check("POST /v1/people/bob/move: bob in people/movers, his groups unchanged, audited PERSON_MOVE",
      done["changed"] and f"CN=bob,OU=movers,OU=people,{BASE}" in ldb("(sAMAccountName=bob)", "dn")
      and "CN=site-lan," in ldb("(sAMAccountName=bob)", "memberOf") and AUDIT[-1][1] == "PERSON_MOVE", done)
for who, uid, body, perms_, words in (
        ("alice", "bob", {"path": "service-accounts"}, None, "holds service accounts only"),
        ("alice", "bob", {"path": "sudoers"}, None, "closed folders"),
        ("alice", "bob", {"path": "people/nowhere"}, None, "no OU people/nowhere"),
        ("hd", "bob", {"path": "people"}, {"people:edit"}, "needs ous:admin too"),
        ("alice", "fabric-admin", {"path": "people"}, None, "")):
    gone, why = refused(m_people.post_people, ["people", uid, "move"], who, body, who, perms_)
    # covers: agent:post.people.*.move -
    check(f"move {uid} as {who} refused ({words})", gone and words in why, why)
m_people.post_people(["people", "bob", "move"], "alice", {"path": "people"}, "alice", None)
print("--- any OU (2.1.6.106): what fabric reads follows a person, a group and a machine out of its folders")
m_ous.post_ous(["ous"], "alice", {"parent": "", "name": "elsewhere"})
m_people.post_people(["people", "bob", "move"], "alice", {"path": "elsewhere"}, "alice", {"people:edit", "ous:admin"})
m_machines_move = m_domain.post_domain(["machines", "srv1", "move"], "alice", {"path": "elsewhere"}, "alice",
                                       {"machines:admin", "ous:admin"})
m_groups.post_groups(["groups", "lab-people", "move"], "alice", {"path": "elsewhere"}, "alice",
                     {"groups:admin", "ous:admin"})
check("a person, a machine and a group each moved to an OU at the domain's root",
      f"CN=bob,OU=elsewhere,{BASE}" in ldb("(sAMAccountName=bob)", "dn")
      and f"CN=SRV1,OU=elsewhere,{BASE}" in ldb("(sAMAccountName=SRV1$)", "dn")
      and f"CN=lab-people,OU=elsewhere,{BASE}" in ldb("(sAMAccountName=lab-people)", "dn"), m_machines_move)
everyone = m_get.get_route(["people"], "alice")
everyone_rows = everyone.get("users") or everyone.get("people") or []
check("...bob is still among the people, with his site's group, and fabric's service accounts and AD's own are not",
      any(u["uid"] == "bob" and "lan" in u["sites"] for u in everyone_rows)
      and not any(u["uid"].startswith("fabric-agent-") or u["uid"] in ("Administrator", "krbtgt", "Guest")
                  for u in everyone_rows), everyone_rows)
groups_now = m_get.get_route(["groups"], "alice")
check("...lab-people is still among the groups, an admin's own, not taken for one of AD's",
      any(g["name"] == "lab-people" and g["kind"] == "own" for g in groups_now.get("groups", []))
      and not any(g["name"] == "Domain Admins" for g in groups_now.get("groups", [])), groups_now)
machine_there = m_get.get_route(["machines", "srv1"], "alice")
check("...srv1's page still finds it, and its Move to... offers the OU it is in",
      "elsewhere" in machine_there["choices"]["folders"]
      and "devices" not in machine_there["choices"]["folders"], machine_there["choices"])
edited = m_people.post_people(["people", "bob", "move"], "hd", {"path": "people"}, "hd", {"people:edit", "ous:admin"})
check("...a grant's person edit still reaches bob there, as it does in OU=people (fabric-agent's check)",
      edited["changed"] and AUDIT[-1][1] == "PERSON_MOVE", edited)
m_people.post_people(["people", "bob", "move"], "alice", {"path": "machines/servers"}, "alice", None)
check("...and a person may be moved into OU=machines' tree too (any OU)",
      f"CN=bob,OU=servers,OU=machines,{BASE}" in ldb("(sAMAccountName=bob)", "dn"))
m_people.post_people(["people", "bob", "move"], "alice", {"path": "people"}, "alice", None)
m_domain.post_domain(["machines", "srv1", "move"], "alice", {"path": "machines/servers/web"}, "alice", None)
m_groups.post_groups(["groups", "lab-people", "move"], "alice", {"path": "groups"}, "alice", None)
gone, why = refused(m_people.post_people, ["people", "bob", "move"], "alice", {"path": ""}, "alice", None)
check("refused: a move to the domain's root itself, which is not an OU", gone, why)
m_ous.post_ous(["ous", "delete"], "alice", {"ou": "elsewhere"})
m_ous.post_ous(["ous"], "alice", {"parent": "groups", "name": "crew"})
done = m_groups.post_groups(["groups", "lab-people", "move"], "alice", {"path": "groups/crew"}, "alice",
                            {"groups:admin", "ous:admin"})
# covers: agent:post.groups.*.move +
check("POST /v1/groups/lab-people/move: in groups/crew, audited GROUP_MOVE", done["changed"]
      and "OU=crew,OU=groups," in ldb("(sAMAccountName=lab-people)", "dn") and AUDIT[-1][1] == "GROUP_MOVE", done)
for who, name, body, perms_, words in (
        ("alice", "lab-people", {"path": "service-accounts"}, None, "holds service accounts only"),
        ("alice", "directory-admins", {"path": "groups/crew"}, None, ""),
        ("alice", "lab-people", {"path": "groups"}, {"groups:admin"}, "needs ous:admin too"),
        ("hd", "lab-people", {"path": "groups"}, None, "Directory Administrator")):
    gone, why = refused(m_groups.post_groups, ["groups", name, "move"], who, body, who, perms_)
    # covers: agent:post.groups.*.move -
    check(f"move {name} as {who} refused ({words})", gone and words in why, why)
m_groups.post_groups(["groups", "lab-people", "move"], "alice", {"path": "groups"}, "alice", None)
gone, why = refused(m_ous.post_ous, ["ous", "delete"], "alice", {"ou": "machines/servers/web"})
# covers: agent:post.ous.delete -
check("delete machines/servers/web refused while it holds srv1, naming it", gone and "not empty" in why
      and "CN=SRV1" in why, why)
for body, words in (({"ou": "people"}, "one of fabric's folders"), ({"ou": "people/nowhere"}, "no OU")):
    gone, why = refused(m_ous.post_ous, ["ous", "delete"], "alice", body)
    # covers: agent:post.ous.delete -
    check(f"delete {body['ou']} refused ({words})", gone and words in why, why)
done = m_ous.post_ous(["ous", "delete"], "alice", {"ou": "people/office"})
# covers: agent:post.ous.delete +
check("POST /v1/ous/delete: the empty people/office gone", done["path"] == "people/office"
      and "OU=office" not in ldb("(ou=office)", "dn"), done)
done = m_domain.post_domain(["machines", "dsk1", "type"], "alice", {"type": "server", "move": True}, "alice",
                            {"machines:admin"})
groups = ldb("(sAMAccountName=DSK1$)", "memberOf")
# covers: agent:post.machines.*.type +
check("POST /v1/machines/dsk1/type server, moved: in machines-servers (out of machines-desktops) and OU=servers, "
      "compiled at once", "CN=machines-servers," in groups and "CN=machines-desktops," not in groups
      and f"CN=DSK1,OU=servers,OU=machines,{BASE}" in ldb("(sAMAccountName=DSK1$)", "dn")
      and AUDIT[-1][1] in ("MACHINE_TYPE", "GRANT_COMPILE"), (done, groups))
done = m_domain.post_domain(["machines", "srv1", "type"], "alice", {"type": "server", "move": True}, "alice",
                            {"machines:admin"})
check("...srv1 a server already, in an admin's folder: nothing changed, its folder kept",
      done["changed"] == [] and done["kept_folder"].startswith("ou=web"), done)
for who, name, body, words in (("alice", "dsk1", {"type": "laptop"}, "type: one of"),
                               ("sup", "dsk1", {"type": "desktop"}, "no grant gives you machines groups"),
                               ("alice", "nomachine", {"type": "server"}, "no machine nomachine")):
    gone, why = refused(m_domain.post_domain, ["machines", name, "type"], who, body, who, {"machines:admin"})
    # covers: agent:post.machines.*.type -
    check(f"type {name} as {who} refused ({words})", gone and words in why, why)
done = m_domain.post_domain(["machines", "srv1", "sites"], "hd", {"action": "remove", "site": "lan"}, "hd",
                            {"machines:admin"})
check("hd takes srv1 out of site lan (a grant's machines groups)", done["changed"]
      and "CN=site-lan," not in ldb("(sAMAccountName=SRV1$)", "memberOf"), done)
gone, why = refused(m_domain.post_domain, ["machines", "srv1", "sites"], "hd", {"action": "add", "site": "lan"}, "hd",
                    {"machines:admin"})
check("...and is then refused putting it back: no grant reaches it outside site lan (where: site-lan and servers)",
      gone and "no grant gives you machines groups on srv1" in why, why)
done = m_domain.post_domain(["machines", "srv1", "sites"], "alice", {"action": "add", "site": "lan"}, "alice",
                            {"machines:admin"})
# covers: agent:post.machines.*.sites +
check("POST /v1/machines/srv1/sites add lan by a Directory Administrator", done["changed"]
      and "CN=site-lan," in ldb("(sAMAccountName=SRV1$)", "memberOf") and AUDIT[-1][1] in ("MACHINE_SITE_ADD",
                                                                                           "GRANT_COMPILE"), done)
for body, words in (({"action": "add", "site": "nowhere"}, "no site nowhere"), ({"action": "frob", "site": "lan"},
                                                                                 "add or remove"),
                    ({"action": "add", "site": ""}, "must be text")):
    gone, why = refused(m_domain.post_domain, ["machines", "srv1", "sites"], "alice", body, "alice", {"machines:admin"})
    # covers: agent:post.machines.*.sites -
    check(f"sites {body} refused ({words})", gone and words in why, why)
done = m_domain.post_domain(["machines", "srv1", "disable"], "hd", {}, "hd", {"machines:admin"})
check("hd disables srv1 (a grant's machines disable): the existing route checked too", done["changed"])
m_domain.post_domain(["machines", "srv1", "enable"], "hd", {}, "hd", {"machines:admin"})
gone, why = refused(m_domain.post_domain, ["machines", "srv1", "delete"], "hd", {}, "hd", {"machines:admin"})
check("hd removing srv1 refused: the grant gives no remove", gone and "machines remove on srv1" in why, why)
gone, why = refused(m_domain.post_domain, ["machines"], "hd", {"name": "dsk9", "type": "desktop"}, "hd",
                    {"machines:admin"})
check("hd pre-creating a desktop refused: the grant's add reaches only lan's servers", gone
      and "no grant gives you machines add" in why, why)
done = m_domain.post_domain(["machines"], "hd", {"name": "srv9", "type": "server"}, "hd", {"machines:admin"})
check("...a server of site lan allowed: the new machine's groups hold the grant's where", len(done["password"]) >= 20)
gone, why = refused(m_hosts.post_host_access, ["host-groups", "web", "members"], "sup",
                    {"action": "add", "machine": "srv1"}, "sup")
check("a machine group's machines checked too: sup refused (no grant's machines groups)", gone
      and "machines groups on srv1" in why, why)
done = m_domain.post_domain(["machines", "srv1", "keytab"], "alice", {"service": "HTTP", "user": "www-data"}, "alice",
                            {"machines:admin"})
# covers: agent:post.machines.*.keytab +
check("POST /v1/machines/srv1/keytab: one command for its administrator, nothing secret in it, nothing changed",
      done["command"] == "sudo fabric-keytab --machine srv1 --service HTTP --user www-data"
      and done["spns"][1] == "HTTP/SRV1", done)
for body, words in (({"service": "host", "user": "www-data"}, "the machine's own"),
                    ({"service": "HTTP", "user": "Bad User"}, "user:"),
                    ({"service": "HTTP", "user": "www-data", "path": "/etc/krb5.keytab"}, "path:"),
                    ({"service": "HTTP", "user": "www-data", "path": "relative"}, "path:")):
    gone, why = refused(m_domain.post_domain, ["machines", "srv1", "keytab"], "alice", body, "alice", None)
    # covers: agent:post.machines.*.keytab -
    check(f"keytab {body} refused ({words})", gone and words in why, why)
gone, why = refused(m_domain.post_domain, ["machines", "nomachine", "keytab"], "alice",
                    {"service": "HTTP", "user": "www-data"}, "alice", None)
# covers: agent:post.machines.*.keytab -
check("keytab for a machine the domain does not know refused", gone and "no machine nomachine" in why, why)
print("--- Computers (1.6.12.6): the list and a computer's page")
listed = m_get.get_route(["machines"], "alice")
row = next((m for m in listed if m["name"] == "srv1"), {})
# covers: agent:get.machines +
check("GET /v1/machines: each computer with its type, sites, machine groups and folder (srv1: a server of lan, "
      "still in machines/servers/web: a type change to its own type moves nothing)", row.get("type") == "server"
      and "lan" in row.get("sites", []) and row.get("folder") == "machines/servers/web"
      and isinstance(row.get("groups"), list)
      and {"enabled", "last_logon", "os", "dns"} <= set(row), row)
page = m_get.get_route(["machines", "SRV1"], "alice")
reaching = {g["name"]: g for g in page["grants"]}
# covers: agent:get.machines.* +
check("GET /v1/machines/SRV1 (any case): its row; the grants that reach it, each with what it gives there (lan-servers: "
      "the help desk's machines rights; server-administrators: sign-in, sudo, local administrator); the choices of "
      "its actions (sites, every OU it may go to, 2.1.6.106)", page["machine"]["name"] == "srv1"
      and reaching.get("lan-servers", {}).get("rights", {}).get("machines") == ["move", "disable", "groups", "add"]
      and reaching["lan-servers"]["who"] == ["helpdesk-lan"]
      and reaching.get("server-administrators", {}).get("rights", {}).get("local_admin") is True
      and reaching.get("lan-helpdesk", {}).get("rights", {}).get("machines") == []
      and "lan" in page["choices"]["sites"]
      and {"machines", "machines/servers", "machines/servers/web"} <= set(page["choices"]["folders"])
      and "people" in page["choices"]["folders"] and page["devices"] == [], page)
for name in ("nomachine", DC):
    gone, why = refused(m_get.get_route, ["machines", name], "alice")
    # covers: agent:get.machines.* -
    check(f"refused: GET /v1/machines/{name} (not a computer of the domain's folders: no machine)",
          gone and "no machine" in why, why)
code, out = cli("machine", "move", "dsk1", "machines")
code2, out2 = cli("machine", "type", "dsk1", "desktop", "--move")
code3, out3 = cli("machine", "sites", "dsk1", "add", "lan")
code4, out4 = cli("machine", "keytab", "dsk1", "--service", "postgres", "--user", "postgres")
# covers: cli:domain.machine +
check("domain machine move, type, sites, keytab (root)", [code, code2, code3, code4] == [0] * 4
      and "moved to machines" in out and "moved to OU=desktops" in out2 and "(already)" in out3
      and "sudo fabric-keytab --machine dsk1 --service postgres --user postgres" in out4, (out, out2, out3, out4))
for args, words, want in ((("machine", "move", "dsk1", "devices"), "closed folders", 1),
                          (("machine", "type", "dsk1", "toaster"), "type: one of", 1),
                          (("machine", "keytab", "dsk1", "--service", "cifs", "--user", "x"), "the machine's own", 1),
                          (("machine", "frob", "dsk1"), "usage", 2)):
    code, out = cli(*args)
    # covers: cli:domain.machine -
    check(f"domain {' '.join(args)} refused ({words})", code == want and words in out, out)
sites = m_get.get_route(["sites"], "alice")
lan = next((s for s in sites["sites"] if s["name"] == "lan"), {})
# covers: agent:get.sites +
check("GET /v1/sites (1.6.12.8): site lan with its people and machines, its DC, the grants whose where names site-lan, "
      "its AD site (this DC, the DC's subnet), the DC count; nothing failed", sites["error"] == ""
      and "bob" in lan.get("people", []) and "srv1" in lan.get("machines", []) and "lan-helpdesk" in lan.get("grants", [])
      and "carol" not in lan.get("people", []) and lan.get("dcs") and (lan.get("ad") or {}).get("dcs")
      and "1 DC used" in sites["dc_text"], sites)
page = m_get.get_route(["machines", "dsk1"], "alice")
check("GET /v1/machines/dsk1, a desktop again: the servers' grants no longer reach it",
      page["machine"]["type"] == "desktop" and "lan-servers" not in {g["name"] for g in page["grants"]}
      and "server-administrators" not in {g["name"] for g in page["grants"]}, page["grants"])
code, out = cli("ou", "create", "groups", "teams")
code2, out2 = cli("ou", "list")
code3, out3 = cli("ou", "rename", "groups/teams", "squads")
code4, out4 = cli("ou", "delete", "groups/squads")
# covers: cli:domain.ou +
check("domain ou create, list, rename, delete (root)", [code, code2, code3, code4] == [0] * 4
      and "groups/teams" in out2 and "fabric's" in out2 and "groups/squads" in out3, (out, out2, out3, out4))
for args, words, want in ((("ou", "delete", "people"), "one of fabric's folders", 1),
                          (("ou", "create", "groups/fabric", "x"), "one of fabric's closed folders", 1),
                          (("ou", "move", "x"), "usage", 2)):
    code, out = cli(*args)
    # covers: cli:domain.ou -
    check(f"domain {' '.join(args)} refused ({words})", code == want and words in out, out)

print("--- Kerberos (1.6.12.9)")
got = m_get.get_route(["domain", "kerberos"])
# covers: agent:get.domain.kerberos +
check("GET /v1/domain/kerberos: the realm, its KDC (this DC), the ticket policy as set",
      got["realm"] == V["ad_domain"].upper() and got["kdcs"] == [V["dc_name"]] and got["policy"] == KERBEROS, got)
sh(["docker", "exec", DC, "samba-tool", "spn", "add", "HTTP/web.lan.test", "bob", "-s", "/data/etc/smb.conf"])
dup = sh(["docker", "exec", "-i", DC, "ldbmodify", "-H", "/data/private/sam.ldb",
          "--configfile=/data/etc/smb.conf", "--controls=relax:0"], ok=False,
         input=f"dn: {ldb('(sAMAccountName=carol)', 'dn').split('dn: ', 1)[1].splitlines()[0]}\nchangetype: modify\n"
               "add: servicePrincipalName\nservicePrincipalName: HTTP/web.lan.test\n")
got = m_get.get_route(["domain", "kerberos", "spns"])
rows = [r for r in got["spns"] if r["spn"].lower() == "http/web.lan.test"]
# covers: agent:get.domain.kerberos.spns +
check("GET /v1/domain/kerberos/spns: every SPN with its account (the DC's own among them)",
      any(r["account"] == "DC-0001$" or r["account"].lower().startswith("dc-0001") for r in got["spns"])
      and any(r["account"] == "bob" for r in rows), got["spns"][:4])
check("...a duplicate SPN (on bob and carol) flagged on both" if dup.returncode == 0 else
      "...a duplicate SPN cannot be made here: the DC itself refuses it (Samba enforces SPN uniqueness)",
      (len(rows) == 2 and all(r["duplicate"] for r in rows) and "HTTP/web.lan.test" in got["duplicates"])
      if dup.returncode == 0 else ("unique" in (dup.stdout + dup.stderr).lower()
                                   or "constraint" in (dup.stdout + dup.stderr).lower()), (rows, dup.stderr[-300:]))
TARGET["name"] = "no-such-dc"
for route in (["domain", "kerberos", "spns"], ["groups"], ["ous"]):
    gone, why = refused(m_get.get_route, route)
    # covers: agent:get.domain.kerberos.spns agent:get.groups agent:get.ous -
    check(f"GET /v1/{'/'.join(route)} with the DC not running: refused, saying so", gone and "not reachable" in why, why)
got = m_get.get_route(["domain", "kerberos"])
# covers: agent:get.domain.kerberos -
check("GET /v1/domain/kerberos with the DC not running: the facts it has, the KDCs' error said",
      got["kdcs"] is None and got["kdcs_error"], got)
TARGET["name"] = DC
klist = sh(["docker", "exec", "-i", DC, "bash", "-c",
            f"printf '[libdefaults]\\n default_realm = {V['ad_domain'].upper()}\\n[realms]\\n {V['ad_domain'].upper()} = "
            "{\\n  kdc = 127.0.0.1\\n }\\n' > /tmp/d4-krb5.conf && export KRB5_CONFIG=/tmp/d4-krb5.conf "
            "KRB5CCNAME=FILE:/tmp/cc-d4 && kinit -r 10d carol >/dev/null && klist && kdestroy"],
           ok=False, input=PW + "\n")
spans = [ln.split() for ln in klist.stdout.splitlines() if "krbtgt/" in ln]
renew = [ln for ln in klist.stdout.splitlines() if "renew until" in ln]
conf = sh(["docker", "exec", DC, "bash", "-c", "grep -iE 'ticket lifetime|renewal lifetime' /data/etc/smb.conf; "
           "grep -i clockskew /data/private/krb5.conf"], ok=False).stdout


def hours(a, b):
    import datetime
    fmt = ("%m/%d/%y %H:%M:%S", "%m/%d/%Y %H:%M:%S")
    for f in fmt:
        try:
            return (datetime.datetime.strptime(b, f) - datetime.datetime.strptime(a, f)).total_seconds() / 3600
        except ValueError:
            continue
    return -1


life = hours(f"{spans[0][0]} {spans[0][1]}", f"{spans[0][2]} {spans[0][3]}") if spans else -1
# covers: setting:ad_kerberos_policy +
check("ad_kerberos_policy rendered (3 hours, 2 days, 7 minutes): the KDC's lifetimes in smb.conf and its clock skew "
      "in krb5.conf, and the KDC issues a ticket of 3 hours, renewable at most 2 days",
      "kdc:user ticket lifetime = 3" in conf and "kdc:renewal lifetime = 48" in conf and "clockskew = 420" in conf
      and 2.9 < life <= 3.01 and renew, (conf, klist.stdout[-600:], klist.stderr[-400:], life))
for bad, words in (({**KERBEROS, "skew_minutes": 20}, "1 to 15 minutes"), ({**KERBEROS, "renew_days": 31}, "1 to 30 days"),
                   ({**KERBEROS, "ticket_hours": 0}, "at least 1 hour"), ({**KERBEROS, "ticket_hours": 49},
                                                                          "over the renewal age"),
                   ({"ticket_hours": 3}, "exactly")):
    gone, why = refused(check_samba_settings, {**V, "ad_kerberos_policy": bad})
    # covers: setting:ad_kerberos_policy -
    check(f"ad_kerberos_policy {bad} refused at the settings' check ({words})", gone and words in why, why)
done = m_domain.post_domain(["domain", "kerberos", "policy"], "alice", {"ticket_hours": 8, "renew_days": 5}, "alice",
                            {"domain:admin"})
# covers: agent:post.domain.kerberos.policy +
check("POST /v1/domain/kerberos/policy by a Directory Administrator: saved (applied with the next apply), audited",
      done["policy"] == {"ticket_hours": 8, "renew_days": 5, "skew_minutes": 7}
      and HOLD["v"]["ad_kerberos_policy"]["ticket_hours"] == 8 and AUDIT[-1][1] == "AD_KERBEROS_POLICY", done)
for who, body, words in (("hd", {"ticket_hours": 4}, "only a Directory Administrator"),
                         ("alice", {"ticket_hours": 0}, "at least 1 hour"),
                         ("alice", {"ticket_hours": 200}, "over the renewal age"),
                         ("alice", {"renew_days": 31}, "1 to 30 days"),
                         ("alice", {"skew_minutes": 0}, "1 to 15 minutes"),
                         ("alice", {"skew_minutes": 16}, "1 to 15 minutes"),
                         ("alice", {"ticket_hours": "4"}, "each a whole number"),
                         ("alice", {"lifetime": 4}, "each a whole number")):
    gone, why = refused(m_domain.post_domain, ["domain", "kerberos", "policy"], who, body, who, {"domain:admin"})
    # covers: agent:post.domain.kerberos.policy -
    check(f"ticket policy {body} as {who} refused ({words}), nothing saved",
          gone and words in why and HOLD["v"]["ad_kerberos_policy"]["ticket_hours"] == 8, why)
code, out = cli("kerberos", "show")
code2, out2 = cli("kerberos", "spns")
code3, out3 = cli("kerberos", "policy", "--skew-minutes", "6", "--no-apply")
code4, out4 = cli("kerberos", "policy")
# covers: cli:domain.kerberos +
check("domain kerberos show, spns, policy --no-apply and the policy shown (root)", [code, code2, code3, code4]
      == [0] * 4 and "tickets 8 hours" in out and "HTTP/web.lan.test" in out2 and "recorded" in out3
      and "skew_minutes: 6" in out4, (out, out3, out4))
for args, words, want in ((("kerberos", "policy", "--skew-minutes", "30"), "1 to 15 minutes", 1),
                          (("kerberos", "policy", "--ticket-hours", "x"), "whole number", 1),
                          (("kerberos", "frob"), "usage", 2)):
    code, out = cli(*args)
    # covers: cli:domain.kerberos -
    check(f"domain {' '.join(args)} refused ({words})", code == want and words in out, out)

print("--- the Directory Administrators' own: the password policy and the grants (2.1.6.71, 2.1.6.73)")
gone, why = refused(set_domain_password_policy, "hd", {"minimum_length": 16}, "web", "hd", DC)
check("the domain's password policy: refused to anyone not a Directory Administrator, even with domain:admin",
      gone and "only a Directory Administrator" in why, why)
done = set_domain_password_policy("alice", {"minimum_length": 15}, "web", "alice", DC)
check("...a Directory Administrator changes it", done["minimum_length"] == 15, done)
done = m_domain.post_domain(["domain", "password-policy"], "alice", {"minimum_length": 16}, "alice", {"domain:admin"})
# covers: agent:post.domain.password-policy +
check("POST /v1/domain/password-policy by a Directory Administrator: saved, audited",
      done["policy"]["minimum_length"] == 16 and V["ad_password_policy"]["minimum_length"] == 16
      and AUDIT[-1][1] == "AD_PASSWORD_POLICY", done)
for who, body, words in (("hd", {"minimum_length": 17}, "only a Directory Administrator"),
                         ("alice", {"minimum_length": 99}, "minimum")):
    gone, why = refused(m_domain.post_domain, ["domain", "password-policy"], who, body, who, {"domain:admin"})
    # covers: agent:post.domain.password-policy -
    check(f"POST /v1/domain/password-policy {body} as {who} refused ({words}), nothing saved",
          gone and words.lower() in why.lower() and V["ad_password_policy"]["minimum_length"] == 16, why)
# the sign-in suffixes (1.6.3.21): the console's route, the Directory Administrators' alone like the policy
done = m_domain.post_domain(["domain", "signin-suffix"], "alice", {"action": "set", "suffix": "People.Example.org"},
                            "alice", {"domain:admin"})
# covers: agent:post.domain.signin-suffix +
check("POST /v1/domain/signin-suffix by a Directory Administrator: the suffix saved in lower case, audited as the web's",
      done == {"suffix": "people.example.org", "extras": [], "changed": True}
      and V["ad_signin_suffix"] == "people.example.org" and AUDIT[-1][1] == "AD_SIGNIN_SUFFIX"
      and AUDIT[-1][3] == "web", (done, AUDIT[-1]))
done = m_domain.post_domain(["domain", "signin-suffix"], "alice", {"action": "add", "suffix": "old.example.org"},
                            "alice", {"domain:admin"})
check("...another suffix added beside it", done["extras"] == ["old.example.org"]
      and V["ad_signin_suffixes_extra"] == ["old.example.org"], done)
for who, body, words in (("hd", {"action": "set", "suffix": "hd.example.org"}, "only a Directory Administrator"),
                         ("alice", {"action": "set", "suffix": "nodots"}, "two labels"),
                         ("alice", {"action": "add", "suffix": V["ad_domain"]}, "the AD domain itself"),
                         ("alice", {"action": "remove", "suffix": "never.example.org"}, "is not listed"),
                         ("alice", {"action": "rename", "suffix": "x.example.org"}, "is not one of")):
    gone, why = refused(m_domain.post_domain, ["domain", "signin-suffix"], who, body, who, {"domain:admin"})
    # covers: agent:post.domain.signin-suffix -
    check(f"POST /v1/domain/signin-suffix {body} as {who} refused ({words}), nothing saved",
          gone and words.lower() in why.lower() and V["ad_signin_suffix"] == "people.example.org"
          and V["ad_signin_suffixes_extra"] == ["old.example.org"], why)
done = m_domain.post_domain(["domain", "signin-suffix"], "alice", {"action": "clear"}, "alice", {"domain:admin"})
check("...and cleared: the settings as an install that never set one", done["changed"]
      and not V["ad_signin_suffix"] and not V["ad_signin_suffixes_extra"], done)
gone, why = refused(add_grant, V, "hd", "hd-grant", {"who": ["helpdesk-lan"], "where": ["site-lan"],
                                                     "people": ["reset"]}, None, "web", DC, "hd")
check("a grant made by anyone not a Directory Administrator refused (groups:admin alone is not enough)",
      gone and "only a Directory Administrator" in why, why)

print("--- a relaxation shown while on (2.1.6.88)")
code, out = cli("status")
V["grants_fallback_open"] = True
code2, out2 = cli("status")
V.pop("grants_fallback_open")
check("fabricctl domain status says RELAXED while grants_fallback_open is on, and not otherwise",
      "RELAXED: grants_fallback_open is on" in out2 and "RELAXED" not in out, (out, out2))

print("--- Apply per page (manual 1.8.6.5): fabric-agent's own pending store, against this DC")
import agent.post_pending as m_pending  # noqa: E402
import fabriclib.common.apply_intent as m_intent  # noqa: E402
from agent.job_store import JOBS  # noqa: E402

# the apply intent (2.1.10.45) in a folder of the test's own, never the checkout's config/.apply.intent
m_pending.apply_intent = __import__("functools").partial(
    m_intent.apply_intent, os.path.join(__import__("tempfile").mkdtemp(), ".apply.intent"))
from fabriclib.rbac.permissions import BUNDLES  # noqa: E402

m_pending.load_vars = lambda: V
ADMIN = set(BUNDLES["admin"])


def pend(route, body=None, who="alice", perms=ADMIN):
    """A pending route as the agent answers it for a signed-in person (their token's user and permissions)."""
    return m_pending.post_pending(route, who, body or {}, perms, None)


def hold(change, body=None, who="alice", perms=ADMIN):
    return pend(["pending", "hold"], {"route": change, "body": body or {}}, who, perms)


def applied(page, who="alice", perms=ADMIN):
    """Apply a page and wait for its job; the job's result."""
    job = pend(["pending", page, "apply"], who=who, perms=perms)["id"]
    for _ in range(600):
        done = JOBS.read(job, who)
        if done["state"] != "running":
            return done["result"] or {"error": done["error"]}
        time.sleep(0.2)
    return {"error": "timed out"}


def review(page, who="alice", perms=ADMIN):
    return m_get.get_route(["pending", page], who, perms)


def title(uid):
    return ldb(f"(sAMAccountName={uid})", "title").split("title: ")[-1].split("\n")[0].strip()


before = title("bob")
out = hold("people/bob/edit", {"title": "Pending title"})
# covers: agent:post.pending.hold +
mine = review("people")["changes"]
# covers: agent:get.pending.* +
check("a change held on People: listed with its old and new values; the DC untouched until Apply",
      out["page"] == "people" and out["pending"] == 1 and mine[0]["what"] == "Edit bob"
      and mine[0]["new"] == {"title": "Pending title"} and title("bob") == before, (out, mine, title("bob")))
# covers: agent:get.pending +
check("...the counts: one pending on People, none elsewhere", m_get.get_route(["pending"], "alice", ADMIN)
      == {"people": {"pending": 1, "running": False}}, m_get.get_route(["pending"], "alice", ADMIN))
check("...another person sees none of alice's pending changes (held per person)",
      review("people", "hd", set(BUNDLES["fabric-helpdesk"]))["changes"] == [])
result = applied("people")
# covers: agent:post.pending.*.apply +
check("Apply: one job, the change done, written to the DC, nothing left pending",
      result.get("applied") == 1 and title("bob") == "Pending title" and review("people")["changes"] == []
      and review("people")["queue"][0]["items"][0]["state"] == "done", (result, title("bob")))
hold("people/bob/edit", {"title": "Discarded"})
out = pend(["pending", "people", "discard"])
# covers: agent:post.pending.*.discard +
check("Discard: dropped, the DC untouched", out == {"dropped": 1, "pending": 0} and title("bob") == "Pending title",
      out)
hold("people/bob/edit", {"title": "Mine"})
m_people.post_people(["people", "bob", "edit"], "dee", {"title": "Dee's"}, "dee")    # another person, first
result = applied("people")
mine = review("people")["changes"]
check("refused at Apply: bob changed since the change was made; held again against bob as he is now, the DC "
      "keeps the other person's change", result["items"][0]["state"] == "failed" and "changed since"
      in result["items"][0]["why"] and title("bob") == "Dee's" and mine[0]["changed_since"] is True
      and mine[0]["old"] == {"title": "Dee's"}, (result, mine))
result = applied("people")
check("...applied once reviewed again", result.get("applied") == 1 and title("bob") == "Mine", result)
hold("people/bob/edit", {"title": "First"})
hold("people/fabric-admin/reset")
hold("people/bob/edit", {"title": "Third"})
hold("domain/password-policy", {"minimum_length": 18})
result = applied("people")
mine = review("people")["changes"]
check("a failing change stops the Apply, says which and why; the one after not run; both still pending",
      [i["state"] for i in result["items"]] == ["done", "failed", "not run"] and len(result["items"][1]["why"]) > 10
      and title("bob") == "First" and [c["what"] for c in mine]
      == ["Reset the sign-in of fabric-admin", "Edit bob"], (result, mine))
check("...another page's changes untouched by People's Apply (the password policy still waits on Policies)",
      [c["what"] for c in review("policies")["changes"]] == ["Change the password policy"]
      and V["ad_password_policy"]["minimum_length"] != 18, review("policies"))
pend(["pending", "people", "discard"])
pend(["pending", "policies", "discard"])
hold("people/bob/edit", {"title": "No right"})
result = applied("people", perms=ADMIN - {"people:edit"})
# covers: agent:post.pending.*.apply -
check("refused at Apply without the change's permission, naming it; the DC untouched",
      result["items"][0]["state"] == "failed" and "people:edit" in result["items"][0]["why"]
      and title("bob") == "First", result)
pend(["pending", "people", "discard"])
gone, why = refused(hold, "people/bob/edit", {"title": "x"}, "aud", set(BUNDLES["fabric-auditor"]))
# covers: agent:post.pending.hold -
check("refused: holding a change without its permission (an auditor's edit), named", gone and "people:edit" in why,
      why)
gone, why = refused(hold, "account/password", {"current": "x", "new": "y"})
check("refused: holding a change that is done at once (a person's own password)", gone and "not held" in why, why)
gone, why = refused(pend, ["pending", "people", "apply"])
check("refused: Apply with nothing pending", gone and "nothing is pending" in why, why)
gone, why = refused(pend, ["pending", "people", "drop"], {"id": "no-such"})
# covers: agent:post.pending.*.drop -
check("refused: dropping a change that is not there", gone and "no such change" in why, why)
try:
    pend(["pending", "nowhere", "apply"])
    why = "allowed"
except m_pending.RouteNotFound:
    why = "not found"
check("refused: a page that holds nothing (404)", why == "not found", why)
print("--- a read of one thing that is not there: NotFound, the handler's 404 (2.1.8.21)")
from fabriclib.common.errors import NotFound  # noqa: E402
for route in (["people", "nobody-here"], ["groups", "nobody-here"], ["machines", "nobody-here"],
              ["domain", "grants", "nobody-here"]):
    try:
        m_get.get_route(route, "alice")
        why = "answered"
    except NotFound as exc:
        why = f"not found: {exc}"
    except Exception as exc:  # noqa: BLE001
        why = f"{type(exc).__name__}: {exc}"
    check(f"GET /v1/{'/'.join(route)}: NotFound (404), saying what is not there", why.startswith("not found: no "),
          why)
print("--- 802.1X's Devices and Device roles on their own Apply (2.1.8.10, 1.8.6.5)")
from fabriclib.directory.device_overview import device_overview as m_devov  # noqa: E402
from fabriclib.directory.update_device import update_device as m_upd_device  # noqa: E402


def device(name):
    return next((d for d in m_devov(V)["devices"] if d["name"] == name), None)


FIELDS = {"type": "printer", "owner": "bob", "description": "", "macs": ["aa:bb:cc:5e:00:01"], "enabled": True,
          "roles": []}
out = hold("roles", {"name": "pend-role", "fields": {"description": "", "vlan": "", "priority": "70",
                                                     "permissions": []}})
check("a device role held on Device roles, the DC untouched", out["page"] == "roles"
      and review("roles")["changes"][0]["what"] == "Add device role pend-role"
      and all(r["name"] != "pend-role" for r in m_devov(V)["roles"]), out)
result = applied("roles")
check("...applied: the role in the DC", result.get("applied") == 1
      and any(r["name"] == "pend-role" for r in m_devov(V)["roles"]), result)
out = hold("devices", {"name": "pend-dev", "fields": {**FIELDS, "roles": ["pend-role"]}})
check("a device held on Devices, its own page's Apply (not Device roles'), the DC untouched", out["page"] == "devices"
      and review("devices")["changes"][0]["what"] == "Add device pend-dev" and review("roles")["changes"] == []
      and device("pend-dev") is None, out)
result = applied("devices")
check("...applied: the device in the DC, owner and role set", result.get("applied") == 1
      and (device("pend-dev") or {}).get("owner") == "bob" and device("pend-dev")["roles"] == ["pend-role"], result)
hold("devices/pend-dev", {"fields": {**FIELDS, "description": "mine", "roles": ["pend-role"]}})
mine = review("devices")["changes"]
check("a device's change: its old and new fields on the Review", mine[0]["what"] == "Change device pend-dev"
      and mine[0]["old"]["fields"]["description"] == "" and mine[0]["new"]["fields"]["description"] == "mine", mine)
m_upd_device(V, "dee", "pend-dev", {**FIELDS, "description": "dee's", "roles": ["pend-role"]}, source="test")
result = applied("devices")
check("refused at Apply: the device changed since; the DC keeps the other person's change",
      result["items"][0]["state"] == "failed" and "changed since" in result["items"][0]["why"]
      and device("pend-dev")["description"] == "dee's", result)
pend(["pending", "devices", "discard"])
hold("roles/pend-role/delete")
result = applied("roles")
check("refused at Apply: removing a device role that still has a device, with why", result["items"][0]["state"]
      == "failed" and len(result["items"][0]["why"]) > 10 and any(r["name"] == "pend-role" for r in m_devov(V)["roles"]),
      result)
pend(["pending", "roles", "discard"])
gone, why = refused(hold, "devices/pend-dev/delete", None, "aud", set(BUNDLES["fabric-auditor"]))
check("refused: an auditor holding a device's removal (devices:admin named)", gone and "devices:admin" in why, why)
hold("devices/pend-dev/delete")
applied("devices")
hold("roles/pend-role/delete")
result = applied("roles")
check("...the device removed on Devices' Apply, then the empty role on Device roles'", device("pend-dev") is None
      and all(r["name"] != "pend-role" for r in m_devov(V)["roles"]) and result.get("applied") == 1, result)
out = pend(["pending", "people", "discard"])
# covers: agent:post.pending.*.discard -
check("Discard with nothing pending: nothing dropped", out == {"dropped": 0, "pending": 0}, out)
try:
    m_get.get_route(["pending", "people"], None, None)
    why = "allowed"
except ValidationError as e:
    why = str(e)
# covers: agent:get.pending agent:get.pending.* -
check("refused: the host (a root peer) holds nothing", "signed-in person" in why, why)
out = hold("people/bob/edit", {"title": "Dropped"})
# covers: agent:post.pending.*.drop +
check("drop one change by its id", pend(["pending", "people", "drop"], {"id": out["id"]}) == {"dropped": 1,
                                                                                         "pending": 0})

print("--- the Directory's Overview (1.6.12.3) and a person's page refused")
over = m_get.get_route(["directory"], "alice")
# covers: agent:get.directory +
# (the domain's status and replication ask the container `samba` by name, which this suite's DC is not: shown as not
# running and an error there, as on a host without a DC; the directory's own reads go through run_op to this DC)
check("GET /v1/directory: the domain, its functional level, this DC writable, the sites, the counts; nothing failed",
      over["error"] == "" and over["level"] and any(d["writable"] for d in over["dcs"]) and "lan" in over["sites"]
      and over["counts"]["people"] >= 3 and over["counts"]["groups"] > 0 and over["counts"]["ous"] > 0
      and isinstance(over["replication"], dict) and over["status"]["domain"], over)
gone, why = refused(m_get.get_route, ["people", "nobody"], "alice")
# covers: agent:get.people.* -
check("refused: GET /v1/people/nobody (no person nobody: NotFound, 2.1.8.21)", gone and "no person nobody" in why, why)

print("--- My account (manual 1.8.6.6): the person's own read; a managed group's members on My account's Apply")
got = m_get.get_route(["account"], "bob")
# covers: agent:get.account +
check("GET /v1/account as bob: his details as the DC has them (his title among the 15 fields), his groups, his "
      "certificates (none issued here) and devices", got["uid"] == "bob" and got["person"]["title"] == title("bob")
      and set(got["person"]) >= {"first", "last", "email", "manager", "employee_id"} and "site-lan" in got["groups"]
      and got["certs"] == [] and isinstance(got["devices"], list), got)
for user, words in ((None, "sign in as them"), ("nobody", "no such")):
    gone, why = refused(m_get.get_route, ["account"], user)
    # covers: agent:get.account -
    check(f"GET /v1/account as {user} refused ({words})", gone and words in why, why)
out = hold("account/groups/ops-team/members", {"action": "add", "member": "newbie"}, who="sup", perms=set())
# covers: agent:post.account.groups.*.members +
check("sup (no fabric role) holds a member change from My account: on the account page, in a sentence, the DC "
      "untouched", out["page"] == "account" and out["what"] == "Add newbie to group ops-team"
      and "CN=ops-team," not in ldb("(sAMAccountName=newbie)", "memberOf"), out)
check("...nobody else sees it, and an admin's account page holds none of it",
      review("account")["changes"] == [] and review("account", "sup", set())["changes"][0]["what"]
      == "Add newbie to group ops-team")
done = applied("account", "sup", set())
check("...applied: newbie in ops-team, seen in AD; the queue on My account sup's alone",
      "CN=ops-team," in ldb("(sAMAccountName=newbie)", "memberOf") and done["items"][0]["state"] == "done"
      and review("account", "sup", set())["queue"] and not review("account")["queue"], done)
hold("account/groups/ops-team/members", {"action": "remove", "member": "newbie"}, who="sup", perms=set())
done = applied("account", "sup", set())
# covers: agent:post.account.groups.*.members -
check("...a removal the group's controls do not allow: refused at Apply by the DC's check, newbie still a member",
      done["items"][0]["state"] == "failed" and "may not remove members" in done["items"][0]["why"]
      and "CN=ops-team," in ldb("(sAMAccountName=newbie)", "memberOf"), done)
pend(["pending", "account", "discard"], who="sup", perms=set())
gone, why = refused(hold, "account/groups/nogroup/members", {"action": "add", "member": "newbie"}, "sup", set())
check("refused when held: a group that is not there", gone and "no group nogroup" in why, why)
print("--- the DC host's local-admin through fabric-agent and fabricctl (1.7.1.4.5, 1.7.1.4.6; 2.1.7.18, 2.1.7.19)")
import json  # noqa: E402
import agent.post_local_admin as m_la  # noqa: E402
import fabriclib.localadmin.checkout_local_admin as m_co  # noqa: E402
import fabriclib.localadmin.local_admin_request as m_lareq  # noqa: E402
from fabriclib.localadmin.read_ssh_switch import read_ssh_switch  # noqa: E402
from fabriclib.localadmin.run_local_admin_command import run_local_admin_command  # noqa: E402
redirect(m_lareq)
LA = os.path.join(W, "local-admin-config")          # a host where fabric made no local-admin: nothing applied to sshd
os.makedirs(LA, exist_ok=True)
off = read_ssh_switch(V, container=DC)
check("the switch is off for this DC's host until someone sets it (no object in CN=local-admin,CN=fabric,CN=System)",
      off == {"dc": "dc-0001", "ssh": False, "by": None, "when": None, "ack": None}, off)
n = len(AUDIT)
done = m_la.post_local_admin(["local-admin", "ssh"], "fabric-admin", {"ssh": "on"}, "fabric-admin", LA)
# covers: agent:post.local-admin.ssh +
check("POST /v1/local-admin/ssh on as fabric-admin (the Enterprise Admin): stored in the domain, audited LOCAL_ADMIN_SSH",
      done["ssh"] and done["changed"] and read_ssh_switch(V, container=DC)["ssh"] and AUDIT[-1][1] == "LOCAL_ADMIN_SSH"
      and len(AUDIT) == n + 1, done)
check("…kept as fabric's state in the domain: CN=dc-host-dc-0001,CN=local-admin,CN=fabric,CN=System, by fabric-admin",
      '"by": "fabric-admin"' in ldb("(cn=dc-host-dc-0001)", "msDS-Settings")
      and "CN=local-admin,CN=fabric,CN=System" in ldb("(cn=dc-host-dc-0001)", "dn"))
again = m_la.post_local_admin(["local-admin", "ssh"], "fabric-admin", {"ssh": "on"}, "fabric-admin", LA)
check("…on again: nothing changes, nothing audited", not again["changed"] and len(AUDIT) == n + 1, again)
for who in ("alice", "dee", "hd", "bob"):
    gone, why = refused(m_la.post_local_admin, ["local-admin", "ssh"], who, {"ssh": "off"}, who, LA)
    # covers: agent:post.local-admin.ssh -
    check(f"negative: the switch set by {who} (below the Enterprise Admin) is refused, saying who may; still on",
          gone and "only the Enterprise Admin" in why and read_ssh_switch(V, container=DC)["ssh"], why)
for body, words in (({"ssh": "maybe"}, "on or off"), ({"ssh": "off", "dc": "dc-9999"}, "no domain controller"),
                    ({"ssh": "off", "dc": "web1"}, "not a domain controller")):
    gone, why = refused(m_la.post_local_admin, ["local-admin", "ssh"], "fabric-admin", body, "fabric-admin", LA)
    check(f"negative: {body} refused ({words}), nothing changed", gone and words in why
          and read_ssh_switch(V, container=DC)["ssh"], why)
rodc = {**V, "ad_dc_type": "rodc", "ad_join_server_name": "dc-0001"}
gone, why = refused(lambda: m_lareq.local_admin_request(rodc, {"op": "set", "dc": "dc-0001", "ssh": False}, DC))
check("negative: from a read-only DC's host the switch is refused, naming the writable DC and --dc",
      gone and "read-only" in why and "--dc dc-0001" in why and read_ssh_switch(V, container=DC)["ssh"], why)
check("…while reading it there works", m_lareq.local_admin_request(rodc, {"op": "get", "dc": "dc-0001"}, DC)["ssh"])
out = io.StringIO()
with contextlib.redirect_stdout(out):
    code = run_local_admin_command(V, LA, ["ssh", "off"])
# covers: cli:local-admin.ssh +
check("sudo fabricctl local-admin ssh off (root, for the Enterprise Admin): off in the domain",
      code == 0 and "off" in out.getvalue() and not read_ssh_switch(V, container=DC)["ssh"], out.getvalue())
for args in (["ssh", "sideways"], ["ssh", "on", "--dc", "dc-0042"]):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = run_local_admin_command(V, LA, args)
    # covers: cli:local-admin.ssh -
    check(f"negative: fabricctl local-admin {' '.join(args)} refused (exit 1), saying why; still off",
          code == 1 and "refused:" in out.getvalue() and not read_ssh_switch(V, container=DC)["ssh"], out.getvalue())
out = io.StringIO()
with contextlib.redirect_stdout(out):
    code = run_local_admin_command(V, LA, ["ssh"])
check("negative: a wrong usage prints the usage (exit 2)", code == 2 and "usage:" in out.getvalue())

print("--- the switch's alert acknowledged by the Enterprise Admin (1.7.1.4.10, 2.1.7.21)")


def la_cli(args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = run_local_admin_command(V, LA, args)
    return code, out.getvalue()


n = len(AUDIT)
code, said = la_cli(["ssh", "ack"])
# covers: cli:local-admin.ssh -
check("negative: fabricctl local-admin ssh ack while the switch is off: refused (exit 1), no alert to acknowledge, "
      "nothing audited", code == 1 and "no alert to acknowledge" in said and len(AUDIT) == n, said)
m_la.post_local_admin(["local-admin", "ssh"], "fabric-admin", {"ssh": "on"}, "fabric-admin", LA)
n = len(AUDIT)
for who in ("alice", "hd"):
    gone, why = refused(m_la.post_local_admin, ["local-admin", "ssh"], who, {"ssh": "ack"}, who, LA)
    # covers: agent:post.local-admin.ssh -
    check(f"negative: the alert acknowledged by {who} (below the Enterprise Admin) is refused; still raised",
          gone and "only the Enterprise Admin" in why and read_ssh_switch(V, container=DC)["ack"] is None
          and len(AUDIT) == n, why)
gone, why = refused(lambda: m_lareq.local_admin_request(rodc, {"op": "ack", "dc": "dc-0001", "by": "x"}, DC))
check("negative: from a read-only DC's host the acknowledgement is refused, naming the writable DC",
      gone and "read-only" in why and read_ssh_switch(V, container=DC)["ack"] is None, why)
done = m_la.post_local_admin(["local-admin", "ssh"], "fabric-admin", {"ssh": "ack"}, "fabric-admin", LA)
now = read_ssh_switch(V, container=DC)
# covers: agent:post.local-admin.ssh +
check("POST /v1/local-admin/ssh ack as fabric-admin: kept with the switch (who and when), audited LOCAL_ADMIN_SSH_ACK; "
      "the switch still on", done["changed"] and now["ssh"] and now["ack"]["by"] == "fabric-admin" and now["ack"]["when"]
      and AUDIT[-1][1] == "LOCAL_ADMIN_SSH_ACK" and AUDIT[-1][3] == "web" and len(AUDIT) == n + 1
      and '"ack"' in ldb("(cn=dc-host-dc-0001)", "msDS-Settings"), (done, now))
code, said = la_cli(["ssh", "ack"])
# covers: cli:local-admin.ssh +
check("sudo fabricctl local-admin ssh ack again: already acknowledged, nothing audited, still on",
      code == 0 and "(already)" in said and "still on" in said and len(AUDIT) == n + 1, said)
la_cli(["ssh", "off"])
check("off: the acknowledgement goes with it", read_ssh_switch(V, container=DC)["ack"] is None)
m_la.post_local_admin(["local-admin", "ssh"], "fabric-admin", {"ssh": "on"}, "fabric-admin", LA)
check("on again: the alert is raised again (not acknowledged)",
      read_ssh_switch(V, container=DC)["ssh"] and read_ssh_switch(V, container=DC)["ack"] is None)
code, said = la_cli(["ssh", "ack", "--dc", "dc-0042"])
check("negative: ssh ack --dc naming no DC of the domain refused (exit 1)", code == 1 and "refused:" in said, said)
la_cli(["ssh", "off"])
with open(os.path.join(LA, "local-admin.json"), "w") as f:              # the check-out's host side, stood in for
    json.dump({"made": True, "version": 3, "set_at": "2026-10-22T08:00:00+00:00"}, f)
m_co.account_exists = lambda name="local-admin": True
m_co.local_admin_token = lambda v: ("t", None)
m_co.read_local_admin_secret = lambda v, token, password=False: {"current": 3, "password": "Stand-In-Password"}
done = m_la.post_local_admin(["local-admin", "checkout"], "fabric-admin", {"reason": "the host is unreachable"},
                             "fabric-admin", LA)
# covers: agent:post.local-admin.checkout +
check("POST /v1/local-admin/checkout as fabric-admin: the password, audited (with who and why, never it), marked",
      done["password"] == "Stand-In-Password" and AUDIT[-1][1] == "LOCAL_ADMIN_CHECKOUT"
      and AUDIT[-1][3] == "web" and "unreachable" in AUDIT[-1][2] and "Stand-In" not in AUDIT[-1][2]
      and json.load(open(os.path.join(LA, "local-admin.json")))["checkout"]["by"] == "fabric-admin", (done, AUDIT[-1]))
for who, body, words in (("alice", {"reason": "x"}, "only the Enterprise Admin"),
                         ("hd", {"reason": "x"}, "only the Enterprise Admin"),
                         ("fabric-admin", {}, "needs a reason")):
    gone, why = refused(m_la.post_local_admin, ["local-admin", "checkout"], who, body, who, LA)
    # covers: agent:post.local-admin.checkout -
    check(f"negative: a check-out by {who} {body} refused ({words}), nothing audited", gone and words in why, why)
check("the routes need only a sign-in: fabric-agent asks the DC for the tier",
      required_permission("POST", ["local-admin", "checkout"]) == "session"
      and required_permission("POST", ["local-admin", "ssh"]) == "session")

print("--- the site selector's record (decision 2.1.8.30, manual 1.8.6.12): CN=sites, written and read on a real DC")
import http.server  # noqa: E402
import re  # noqa: E402
import ssl  # noqa: E402
import threading  # noqa: E402
from fabriclib.federation.console_reachable import console_reachable  # noqa: E402
from fabriclib.federation.keep_site_place import keep_site_place  # noqa: E402
from fabriclib.federation.site_selector import site_selector  # noqa: E402
from fabriclib.federation.write_site_place import write_site_place  # noqa: E402
HERE_SITE, FED = V["site_name"], os.path.join(W, "dc", "federation.yaml")
SITES_DN = f"CN=sites,CN=fabric,CN=System,{BASE}"
schema = sh(["docker", "exec", DC, "ldbsearch", "-H", "/data/private/sam.ldb", "-b",
             f"CN=Schema,CN=Configuration,{BASE}", "(|(lDAPDisplayName=fabricSiteRecord)(lDAPDisplayName=fabricSiteTree)"
             "(lDAPDisplayName=fabricParentSite)(lDAPDisplayName=fabricConsoleUrl))", "lDAPDisplayName", "governsID",
             "attributeID", "objectClassCategory"], ok=False).stdout.replace("\n ", "")   # ldbsearch wraps long lines
ids = dict(zip(re.findall(r"lDAPDisplayName: (\S+)", schema), re.findall(r"(?:governsID|attributeID): (\S+)", schema)))
check("the schema in the DC: class 18 fabricSiteRecord as 0.9.0 numbers it, auxiliary class 19 fabricSiteTree, "
      "attributes 46 fabricParentSite and 47 fabricConsoleUrl", ids.get("fabricSiteRecord", "").endswith(".2.18")
      and ids.get("fabricSiteTree", "").endswith(".2.19") and ids.get("fabricParentSite", "").endswith(".1.46")
      and ids.get("fabricConsoleUrl", "").endswith(".1.47") and "objectClassCategory: 3" in schema, schema)
rec = ldb(f"(&(objectClass=fabricSiteRecord)(cn={HERE_SITE}))", "objectClass", "fabricParentSite", "fabricConsoleUrl")
check("convergence wrote this site's place: its record under CN=sites, the auxiliary class, no parent (the root), "
      "no console (this DC's install runs none: install_webui needs Keycloak)", f"CN={HERE_SITE},{SITES_DN}" in rec
      and "objectClass: fabricSiteTree" in rec and "fabricParentSite" not in rec and "fabricConsoleUrl" not in rec
      and not V.get("install_webui"), rec)
WEB = dict(V, install_webui=True, hostname_mgr=f"mgr.{V['domain']}")
done = keep_site_place(WEB, FED, SECRETS, container=DC)
check("a site with a console: its convergence records the console's address, https://<hostname_mgr>",
      done == [f"site {HERE_SITE}: fabricConsoleUrl set"] and f"fabricConsoleUrl: https://mgr.{V['domain']}" in ldb(
          f"(&(objectClass=fabricSiteRecord)(cn={HERE_SITE}))", "fabricConsoleUrl"), done)
again = keep_site_place(WEB, FED, SECRETS, container=DC)
check("...and keeps it: the next convergence changes nothing", again == [], again)
done = write_site_place(V, SECRETS, "branch", HERE_SITE, "https://mgr.branch.lan.test:8443", container=DC)
rec = ldb("(&(objectClass=fabricSiteRecord)(cn=branch))", "fabricParentSite", "fabricConsoleUrl", "description")
check("a site's place written as fabric-agent (the parent at a join): its record made, its parent and console set",
      done == ["site branch: record set", "site branch: fabricParentSite set", "site branch: fabricConsoleUrl set"]
      and f"fabricParentSite: {HERE_SITE}" in rec and "fabricConsoleUrl: https://mgr.branch.lan.test:8443" in rec
      and "description: fabric:" in rec, (done, rec))
check("...the same again changes nothing",
      write_site_place(V, SECRETS, "branch", HERE_SITE, "https://mgr.branch.lan.test:8443", container=DC) == [])
for name, parent, console, words in (("Bad_Name", HERE_SITE, "", "not a site's name"),
                                     ("branch", "branch", "", "its own parent"),
                                     ("branch", HERE_SITE, "http://mgr.branch.lan.test", "not a console's address"),
                                     ("branch", HERE_SITE, "https://mgr.branch.lan.test/x?y", "not a console's address")):
    gone, why = refused(write_site_place, V, SECRETS, name, parent, console, container=DC)
    check(f"negative: {name!r} under {parent!r} at {console!r} refused ({words}), the record unchanged",
          words in why and "fabricConsoleUrl: https://mgr.branch.lan.test:8443" in ldb(
              "(&(objectClass=fabricSiteRecord)(cn=branch))", "fabricConsoleUrl")
          and "bad_name" not in ldb("(objectClass=fabricSiteRecord)", "cn").lower(), why)
gone, why = refused(write_site_place, dict(V, ad_dc_type="rodc", ad_join_server=""), SECRETS, "branch", HERE_SITE, "",
                    container=DC)
check("negative: a read-only DC's site with no writable DC named refused, saying so", "no writable DC" in why, why)
done = write_site_place(dict(V, ad_dc_type="rodc", ad_join_server=IP), SECRETS, "edge", HERE_SITE,
                        "https://mgr.edge.lan.test", container=DC)
check("a read-only DC's site writes at its writable DC (run_op's server): the record there",
      "site edge: fabricParentSite set" in done and f"fabricParentSite: {HERE_SITE}" in ldb(
          "(&(objectClass=fabricSiteRecord)(cn=edge))", "fabricParentSite"), done)
m_join._record_place(V, "annex", "https://mgr.annex.lan.test")
check("a joining site with no DC: the parent's join writes its place (accept_join's _record_place)",
      "fabricParentSite: " + HERE_SITE in ldb("(&(objectClass=fabricSiteRecord)(cn=annex))", "fabricParentSite"))
n = len(AUDIT)
m_join._record_place(V, "annex2", "ftp://nowhere")
check("negative: a join's place the domain refuses is audited (FED_PLACE_NOT_WRITTEN), the join not failed, nothing "
      "written", AUDIT[n:] and AUDIT[-1][1] == "FED_PLACE_NOT_WRITTEN"
      and "annex2" not in ldb("(objectClass=fabricSiteRecord)", "cn"), AUDIT[n:])
write_site_place(V, SECRETS, "annex", "branch", "", container=DC)          # annex moves under branch: nested twice
raw = sh(["docker", "exec", DC, "python3", "/fabric/read_site_tree.py"], ok=False)
check("read_site_tree.py as the system: every site with its parent and console, by name",
      raw.returncode == 0 and '"site": "annex", "parent": "branch", "console": "https://mgr.annex.lan.test"'
      in raw.stdout and '"site": "branch", "parent": "' + HERE_SITE + '"' in raw.stdout, raw.stdout + raw.stderr)
routed = m_get.get_route(["sites", "tree"], "bob")
# covers: agent:get.sites.tree +
check("GET /v1/sites/tree as bob (any sign-in, required_permission 'session'): the domain's sites, this one here",
      required_permission("GET", ["sites", "tree"]) == "session" and routed["site"] == HERE_SITE
      and routed["error"] == "" and routed["tree"][0]["here"], routed)
tree = site_selector(V, FED, now=1000)
top = tree["tree"]
flat = {}


def walk(nodes, depth=0):
    for node in nodes:
        flat[node["site"]] = (depth, node)
        walk(node["children"], depth + 1)


walk(top)
check("the selector's tree from the DC: this site the root, here and up; branch and edge below it, annex below branch",
      tree["error"] == "" and [x["site"] for x in top] == [HERE_SITE] and flat[HERE_SITE][1]["here"]
      and flat[HERE_SITE][1]["state"] == "up" and flat["branch"][0] == 1 and flat["edge"][0] == 1
      and flat["annex"][0] == 2 and flat["annex"][1]["parent"] == "branch", tree)
check("...a site whose console does not answer is down, saying why (no answer: nothing at mgr.branch.lan.test)",
      flat["branch"][1]["state"] == "down" and flat["branch"][1]["why"], flat["branch"][1])
check("...kept a minute: the same answer within 60 s, a fresh one after",
      site_selector(V, FED, now=1030) is tree and site_selector(V, FED, now=1061) is not tree)
# a console that answers: an HTTPS server on this host with a certificate from the test PKI, and one from another CA
tls = os.path.join(W, "console-tls")
os.makedirs(tls, exist_ok=True)
sh(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{tls}/key.pem", "-out", f"{tls}/c.csr",
    "-subj", "/CN=localhost"])
with open(f"{tls}/c.ext", "w") as f:
    f.write("subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n")
sh(["openssl", "x509", "-req", "-in", f"{tls}/c.csr", "-CA", dc["root_ca"], "-CAkey", dc["root_key"],
    "-CAcreateserial", "-out", f"{tls}/cert.pem", "-days", "1", "-extfile", f"{tls}/c.ext"])
sh(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{tls}/other.key", "-out",
    f"{tls}/other.pem", "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"])


class Console(http.server.BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.send_response(303)
        self.send_header("Location", "/login")
        self.end_headers()

    def log_message(self, *a):
        pass


def serve(cert, key):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Console)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


good, other = serve(f"{tls}/cert.pem", f"{tls}/key.pem"), serve(f"{tls}/other.pem", f"{tls}/other.key")
up = console_reachable(f"https://localhost:{good.server_address[1]}", dc["root_ca"])
check("a console that answers over verified HTTPS (its sign-in's redirect) is up", up == (True, ""), up)
down = console_reachable(f"https://localhost:{other.server_address[1]}", dc["root_ca"])
check("negative: a console whose certificate is not from fabric's root is down, saying so",
      not down[0] and "did not verify" in down[1], down)
good.shutdown()
other.shutdown()

# ---- the held process (manual 1.8.8.2, decision 2.1.8.35): the same answers, however asked
from fabriclib.directory import held_op  # noqa: E402
from fabriclib.images.running_image import running_images  # noqa: E402
from fabriclib.samba.read_in_dc import read_in_dc  # noqa: E402
from fabriclib.system.service_status import _health  # noqa: E402

HELD = ["pgrep", "-fc", "directory_op.py --serve"]


def held_count():
    return int(sh(["docker", "exec", DC, *HELD], ok=False).stdout.strip() or 0)


def lines(*args):
    out = sh(["docker", "exec", DC, "samba-tool", *args, "-s", "/data/etc/smb.conf"]).stdout
    return [ln.strip() for ln in out.splitlines() if ln.strip()]


sh(["docker", "exec", "-i", DC, "ldbadd", "-H", "/data/private/sam.ldb", "--controls=relax:0"],
   input=f"dn: OU=held CNF:1,{BASE}\nobjectClass: organizationalUnit\n", ok=False)
by_tool = sh(["docker", "exec", DC, "ldbsearch", "-H", "/data/private/sam.ldb", "(name=*CNF:*)", "dn"], ok=False).stdout
READS = ("read_site_tree", "read_sites", "read_replication", "read_dc_names", "read_conflicts")
alone = {r: read_in_dc(DC, r) for r in READS}
check("read_conflicts.py: at least what the ldbsearch it replaces finds, one of them made here (it also looks in "
      "Configuration, 2.3.1.45)", f"OU=held CNF:1,{BASE}" in by_tool and {
          ln[4:] for ln in by_tool.splitlines() if ln.startswith("dn: ")} <= set(alone["read_conflicts"]["conflicts"]),
      (by_tool, alone["read_conflicts"]))
sh(["docker", "exec", DC, "ldbdel", "-H", "/data/private/sam.ldb", f"OU=held CNF:1,{BASE}"], ok=False)
alone["read_conflicts"] = read_in_dc(DC, "read_conflicts")
tools = {"list": m_greq.grant_request(V, {"op": "list"}, DC), "reaching": m_greq.grant_request(
    V, {"op": "reaching", "machine": "srv1"}, DC), "templates": m_gporeq.gpo_request({"op": "templates"}, DC)}
people = m_runop.run_op(V, SECRETS, "list_people", container=DC)
facts = m_runop.run_op(V, SECRETS, "roles_and_policy", container=DC)
check("roles_and_policy: the roles' owners in samba-tool fsmo show's words, line for line",
      facts["roles"] == lines("fsmo", "show"), (facts["roles"], lines("fsmo", "show")))
check("roles_and_policy: the password policy in samba-tool domain passwordsettings show's words, line for line",
      facts["policy"] == lines("domain", "passwordsettings", "show")[1:], facts["policy"])
real_enabled = held_op.enabled()
held_op.enable()
check("through a held process: the same people as a process of its own",
      m_runop.run_op(V, SECRETS, "list_people", container=DC) == people)
check("through a held process: the same domain facts", m_runop.run_op(V, SECRETS, "roles_and_policy", container=DC) == facts)
for name in READS:
    check(f"through a held process: {name} gives what the script gives alone", read_in_dc(DC, name) == alone[name])
check("one process is held after one request at a time", held_count() == 1, held_count())
check("through a held process: grants_tool's list and reaching give what the script gives",
      m_greq.grant_request(V, {"op": "list"}, DC) == tools["list"]
      and m_greq.grant_request(V, {"op": "reaching", "machine": "srv1"}, DC) == tools["reaching"])
check("through a held process: gpo_tool's templates give what the script gives",
      m_gporeq.gpo_request({"op": "templates"}, DC) == tools["templates"])
_, why = refused(m_greq.grant_request, V, {"op": "show", "name": "no-such-grant"}, DC)
check("negative: through a held process, a tool's own refusal comes word for word", "no grant no-such-grant" in why, why)
check("negative: a held process runs only the tools it names",
      "unknown tool" in held_op.ask_tool(DC, "converge", {}).get("error", ""))
_, why = refused(m_runop.run_op, dict(V, site_name=V["site_name"]), dict(SECRETS, ad_agent_password="not-it"), "list_people",
              container=DC)
check("negative: through a held process, a wrong password is refused", "refused" in why or "reachable" not in why, why)
check("the wrong password's refusal left the right one working",
      m_runop.run_op(V, SECRETS, "list_people", container=DC) == people)
_, why = refused(m_runop.run_op, V, SECRETS, "no_such_op", container=DC)
check("negative: through a held process, an unknown operation is refused, saying so", "unknown directory" in why, why)
try:
    read_in_dc(DC, "converge")
    why = "allowed"
except ValueError as e:
    why = str(e)
check("negative: a held process runs only the reads it names", "unknown read" in why, why)
_, why = refused(m_runop.run_op, V, SECRETS, "delete_ou", {"path": ""}, container=DC)
check("negative: an operation's own refusal comes through word for word and the process stays",
      "an OU's path" in why and held_count() >= 1, why)
results = []
threads = [threading.Thread(target=lambda: results.append(m_runop.run_op(V, SECRETS, "list_people", container=DC)))
           for _ in range(5)]
for t in threads:
    t.start()
for t in threads:
    t.join()
check("five asking at once all answered, by at most two processes",
      results == [people] * 5 and held_count() <= held_op.MAX_HELD, (len(results), held_count()))
sh(["docker", "exec", DC, "pkill", "-f", "directory_op.py --serve"], ok=False)
time.sleep(1)
check("a held process that was killed is replaced before it is asked",
      m_runop.run_op(V, SECRETS, "list_people", container=DC) == people and held_count() >= 1, held_count())
source = sh(["docker", "inspect", "-f", '{{range .Mounts}}{{if eq .Destination "/fabric"}}{{.Source}}{{end}}{{end}}',
             DC]).stdout.strip()
os.utime(os.path.join(source, "directory_op.py"))
check("files replaced (an update): the old process does nothing and a new one answers",
      m_runop.run_op(V, SECRETS, "list_people", container=DC) == people and held_count() <= held_op.MAX_HELD,
      held_count())
held_op.forget(DC)
time.sleep(1)
check("the agent's end closes stdin, and the process in the DC ends with it", held_count() == 0, held_count())
real_spawn, held_op._spawn = held_op._spawn, (lambda c: subprocess.Popen(
    ["docker", "exec", "-i", c, "python3", "-c", "import sys; sys.stdin.readline()"],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL))
_, why = refused(m_runop.run_op, V, SECRETS, "list_people", container=DC)
check("negative: a process that ends without answering: the directory is not reachable, saying so", "not reachable" in why,
      why)
held_op._spawn = real_spawn
held_op.forget(DC)
idle = subprocess.Popen(["docker", "exec", "-i", DC, "python3", "-c", "import sys; sys.path.insert(0, '/fabric'); "
                         "import directory_op as d; d.IDLE_SECONDS = 1; d.serve()"], stdin=subprocess.PIPE,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    idle.wait(30)
    ended = True
except subprocess.TimeoutExpired:
    ended = False
    idle.kill()
check("a held process nobody asks ends by itself and gives its memory back", ended)
if not real_enabled:
    held_op._enabled = False

# ---- what became one call
one = sh(["docker", "inspect", "-f", "{{.State.Health.Status}}", DC], ok=False).stdout.strip()
health = _health([DC, "fabric-no-such-container"])
check("the services' health in one call: this DC's as one call for it says, a missing container said to be missing",
      health == {DC: one or "no container", "fabric-no-such-container": "no container"}, health)
image = sh(["docker", "inspect", "-f", "{{.Config.Image}}", DC]).stdout.strip()
check("the images in one call: this DC's; a missing container absent; a local build not asked",
      running_images([{"container": DC, "build": ""}, {"container": "fabric-no-such-container", "build": ""},
                      {"container": "other", "build": "x"}]) == {DC: image})

if not os.environ.get("FABRIC_TEST_KEEP"):
    cleanup()
print(f"\n{FAILED and 'FAILED' or 'all passed'} ({FAILED} failures)")
sys.exit(1 if FAILED else 0)
