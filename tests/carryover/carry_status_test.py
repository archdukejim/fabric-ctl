"""What the carry-over did here, as the console's Backups page reads it (carryover/carry_status; manual
1.3.7.16.4): each part's last run in the parts' order, counts in place of the carried entries, the source's name
and never its path, a record that cannot be read said and not raised, and nothing on an install never rebuilt.
Real files: the record is written by write_carry_record and read back.
    python3 tests/carryover/carry_status_test.py"""
import json
import os
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[0:0] = [os.path.join(REPO, "src")]
from fabriclib.carryover.carry_record import write_carry_record  # noqa: E402
from fabriclib.carryover.carry_status import carry_status  # noqa: E402

PASS = FAIL = 0


def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"PASS {name}")
    else:
        FAIL += 1
        print(f"FAIL {name} {str(detail)[:900]}")


with tempfile.TemporaryDirectory() as tmp:
    config, work = os.path.join(tmp, "config"), os.path.join(tmp, "work")
    check("an install never rebuilt: no part, no error", carry_status(config, work) == {"parts": [], "error": ""},
          carry_status(config, work))

    MANIFEST = {"made": "2026-12-31T09:03:01Z"}
    SOURCE = "/var/backups/fabric/fabric-old-20261231T090301Z-manual.fabric.tar"
    # written out of the parts' order, and before and after setup, as a real rebuild writes them
    write_carry_record(config, "pki", MANIFEST, SOURCE, ["the CA put in place"], [], False, work)
    write_carry_record(config, "settings", MANIFEST, SOURCE, ["142 settings written"], [], False, work)
    before = carry_status(config, work)
    check("before setup the record is the work folder's: the two parts that run there, in the parts' order",
          [p["part"] for p in before["parts"]] == ["settings", "pki"], before)
    write_carry_record(config, "people", MANIFEST, SOURCE, ["person alice", "group crew", "grant crew-desks"],
                       [("person pat.admin", "one of that name is there already")], True, work)
    write_carry_record(config, "dns", MANIFEST, SOURCE, ["A nas"], [("A @ of lan.test", "the domain controller's")],
                       True, work)
    out = carry_status(config, work)
    check("after setup: every part run, in the parts' order whatever order they were written in",
          [p["part"] for p in out["parts"]] == ["settings", "pki", "dns", "people"] and out["error"] == "", out)
    people = out["parts"][-1]
    check("a part: when it ran, how many entries it carried, and what it left with the reason",
          people["did"] == 3 and people["listed"] == [["person pat.admin", "one of that name is there already"]]
          and people["when"].endswith("Z") and people["made"] == "2026-12-31T09:03:01Z", people)
    check("negative: the carried entries themselves are not sent (they name every person and record), only the count",
          "alice" not in json.dumps(out) and "crew-desks" not in json.dumps(out), out)
    check("negative: the source is named, its path on the host is not",
          all(p["file"] == "fabric-old-20261231T090301Z-manual.fabric.tar" for p in out["parts"])
          and "/var/backups" not in json.dumps(out), out)

    with open(os.path.join(config, "carry-over.json"), "w") as f:
        f.write("{ not json")
    bad = carry_status(config, work)
    check("negative: a record edited into something that is not JSON: said with the file's name, nothing raised",
          bad["parts"] == [] and "cannot be read" in bad["error"] and "carry-over.json" in bad["error"], bad)
    with open(os.path.join(config, "carry-over.json"), "w") as f:
        json.dump({"people": "not a run", "a-part-of-a-later-release": {"when": "x"}}, f)
    odd = carry_status(config, work)
    check("negative: a part's entry that is not a run, and a part this release does not know: passed by",
          odd == {"parts": [], "error": ""}, odd)

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
