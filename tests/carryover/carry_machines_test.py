"""The carry-over's `machines` part and the bundle's file it reads (carryover/carry_machines, carryover/
dump_machines; manual 1.3.7.17, decision 2.1.3.14): a list only. The machines the old domain had joined that
this one does not have are listed as left, nothing is made, fabric's own hosts are never in the file, and a machine
that has joined since drops off the list. The bundle's section is stood in for by the file dump_machines writes;
the real bundle and the real DC are the sandbox's rebuild.
    python3 tests/carryover/carry_machines_test.py"""
import json
import os
import shutil
import stat
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[0:0] = [os.path.join(REPO, "src")]
from fabriclib.carryover import carry_machines as cm  # noqa: E402
from fabriclib.carryover.dump_machines import dump_machines  # noqa: E402
from fabriclib.common.errors import ValidationError  # noqa: E402

PASS = FAIL = 0


def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"PASS {name}")
    else:
        FAIL += 1
        print(f"FAIL {name} {str(detail)[:900]}")


V = {"site_name": "hq", "dc_name": "dc1"}
OLD = [{"name": "nas", "dns": "nas.ad.lan.test", "os": "Debian 13", "type": "server", "folder": "machines/servers",
        "dn": "CN=NAS,OU=servers,OU=machines,DC=ad,DC=lan,DC=test", "enabled": True},
       {"name": "desk-7", "dns": "", "os": "", "type": "", "folder": "machines", "dn": "x"},
       {"name": "fabric-1", "dns": "fabric-1.ad.lan.test", "os": "Ubuntu", "type": "", "folder": "fabric-hosts"}]
work = tempfile.mkdtemp()
dumps = os.path.join(work, "dumps")
os.makedirs(dumps)
path = dump_machines(V, dumps, read=lambda v: OLD)
with open(path) as f:
    held = json.load(f)
check("the bundle's file lists the joined machines by name, with what says which machine it is and no more",
      held == {"machines": [{"name": "desk-7", "dns": "", "os": "", "type": "", "folder": "machines"},
                            {"name": "nas", "dns": "nas.ad.lan.test", "os": "Debian 13", "type": "server",
                             "folder": "machines/servers"}]}, held)
check("negative: fabric's own host is not in it (it is rebuilt with the install)",
      all(m["name"] != "fabric-1" for m in held["machines"]), held)
check("the file is the owner's alone, in the section's carry-over folder",
      path == os.path.join(dumps, "carry-over", "machines.json") and stat.S_IMODE(os.stat(path).st_mode) == 0o600
      and stat.S_IMODE(os.stat(dumps).st_mode) == 0o700, path)


def refuses(exc):
    def read(v):
        raise exc
    return read


try:
    dump_machines(V, os.path.join(work, "none"), read=refuses(ValidationError("the DC does not answer")))
    check("negative: a DC that does not answer writes no file and says so", False)
except ValidationError as e:
    check("negative: a DC that does not answer writes no file and says so",
          "does not answer" in str(e) and not os.path.exists(os.path.join(work, "none", "carry-over")), e)


def section(holds):
    """open_section stood in for: the packed file put where the part looks, or the refusal a bundle without it
    gives."""
    def open_it(bundle, name, identity, dest=None, only=None):
        if holds is None:
            raise ValidationError("the section holds no carry-over/machines.json")
        target = os.path.join(dest, only[0])
        os.makedirs(os.path.dirname(target))
        if isinstance(holds, str):
            shutil.copy(holds, target)
        else:
            with open(target, "w") as f:
                json.dump(holds, f)
    return open_it


scratch = os.path.join(work, "run")
os.makedirs(scratch)
cm.open_section = section(path)
made = []
got = cm.carry_machines(V, "bundle", "key", read=lambda v: made.append(v) or [{"name": "fabric-2"}],
                        scratch_root=scratch)
why = dict(got["listed"])
check("positive: each machine the old domain had that this one lacks is listed as still to join, with what it is",
      sorted(why) == ["machine desk-7", "machine nas (Debian 13, server)"] and got["added"] == [], got)
check("the list says what to do and that nothing was made", all(
    "leaves that one and joins this one" in w and "4.6.6" in w and "Nothing was made" in w for w in why.values()), why)
check("negative: the part leaves nothing behind in its scratch folder", os.listdir(scratch) == [], os.listdir(scratch))
got = cm.carry_machines(V, "bundle", "key", read=lambda v: [{"name": "NAS"}, {"name": "fabric-2"}],
                        scratch_root=scratch)
check("a machine that has joined this domain since is no longer listed, whatever its name's case",
      [w for w, _ in got["listed"]] == ["machine desk-7"], got)
got = cm.carry_machines(V, "bundle", "key", dry=True, read=lambda v: [{"name": "nas"}, {"name": "desk-7"}],
                        scratch_root=scratch)
check("every machine joined: nothing is listed", got == {"added": [], "listed": []}, got)
for name, holds, words in (("a bundle without the file (an older release's, or a DC that was down)", None,
                            "holds no list of machines"),
                           ("a file that is not a list of machines", {"people": []}, "not a carry-over's"),
                           ("a file whose machines are not a list", {"machines": "nas"}, "not a carry-over's")):
    cm.open_section = section(holds)
    try:
        cm.carry_machines(V, "bundle", "key", read=lambda v: [], scratch_root=scratch)
        check(f"negative: {name} is refused, saying why", False)
    except ValidationError as e:
        check(f"negative: {name} is refused, saying why", words in str(e) and os.listdir(scratch) == [], e)
cm.open_section = section(path)
try:
    cm.carry_machines(V, "bundle", "key", read=refuses(ValidationError("the DC is not running")), scratch_root=scratch)
    check("negative: this install's DC not answering is said, not taken as no machine joined", False)
except ValidationError as e:
    check("negative: this install's DC not answering is said, not taken as no machine joined",
          "not running" in str(e), e)
shutil.rmtree(work)

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
