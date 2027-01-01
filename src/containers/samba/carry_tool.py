"""The carry-over's entry point inside the DC (manual 1.3.7.16.2, 1.3.7.16.3), run as root on its own database (no
credentials, no network) by fabriclib/carryover/carry_request:
    docker exec -i samba python3 /fabric/carry_tool.py < request.json
The request on stdin: {"op": "export", "bundles": [names]} | {"op": "import", "data": the export, "site", "gid",
"bundles", "passwords", "dry"}: the people, the admins' own groups and the grants. Password hashes travel only on
stdin and stdout, never a command line. Prints one JSON object: {"result": ...} or {"error": message} (exit 0 either
way)."""
import json
import sys

import ldb

from carry_grants_in import carry_grants_in
from carry_people_in import carry_people_in
from carry_people_out import carry_people_out
from grant_store import read_grants
from open_samdb import open_samdb

CONF = "/data/etc/smb.conf"


def run(req):
    """Purpose: one operation.
    Inputs:  req — the request (above).
    Returns: export: carry_people_out's result and "grants" (grant_store.read_grants'). import: what
             carry_people_in and carry_grants_in added and listed, together.
    Fails:   ValueError for an unknown operation or data that is not an export; ldb.LdbError.
    Feeds:   this script's main."""
    samdb, _ = open_samdb(CONF)
    op = req.get("op")
    if op == "export":
        return {**carry_people_out(samdb, req.get("bundles") or ()), "grants": read_grants(samdb)}
    if op == "import":
        dry = bool(req.get("dry"))
        did = carry_people_in(samdb, req.get("data"), req["site"], int(req["gid"]), req.get("bundles") or (),
                              passwords=bool(req.get("passwords", True)), dry=dry)
        coming = [a[len("group "):] for a in did["added"] if a.startswith("group ")]
        grants = carry_grants_in(samdb, req["data"].get("grants") or [], coming, dry)   # none in an older file
        return {"added": did["added"] + grants["added"], "listed": did["listed"] + grants["listed"]}
    raise ValueError(f"unknown operation {op}")


def main():
    """Purpose: read the request, print the result or the refusal as one JSON line.
    Inputs:  stdin.
    Returns: None.
    Fails:   json.JSONDecodeError for a request that is not JSON.
    Feeds:   docker exec."""
    try:
        print(json.dumps({"result": run(json.load(sys.stdin))}))
    except (ValueError, KeyError) as e:
        print(json.dumps({"error": str(e)}))
    except ldb.LdbError as e:
        print(json.dumps({"error": f"the directory refused it: {e.args[1] if len(e.args) > 1 else e}"}))


if __name__ == "__main__":
    main()
