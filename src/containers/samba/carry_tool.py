"""The carry-over's entry point inside the DC (manual 1.3.7.16.2, 1.3.7.16.3), run as root on its own database (no
credentials, no network) by fabriclib/carryover/carry_request:
    docker exec -i samba python3 /fabric/carry_tool.py < request.json
The request on stdin: {"op": "export", "bundles": [names]} | {"op": "import", "data": the export, "site", "gid",
"bundles", "passwords", "dry"}: the people, the admins' own groups, the grants, the host groups and the sudo rules.
Password hashes travel only on stdin and stdout, never a command line. Prints one JSON object: {"result": ...} or
{"error": message} (exit 0 either way)."""
import json
import sys

import ldb

from carry_grants_in import carry_grants_in
from carry_people_in import carry_people_in
from carry_people_out import carry_people_out
from carry_sudo_in import carry_sudo_in
from grant_store import read_grants
from list_host_groups import list_host_groups
from list_sudo_rules import list_sudo_rules
from open_samdb import open_samdb

CONF = "/data/etc/smb.conf"


def run(req):
    """Purpose: one operation.
    Inputs:  req — the request (above).
    Returns: export: carry_people_out's result with "grants" (grant_store.read_grants'), "host_groups"
             (list_host_groups') and "sudo_rules" (list_sudo_rules'). import: what carry_people_in,
             carry_grants_in and carry_sudo_in added and listed, together.
    Fails:   ValueError for an unknown operation or data that is not an export; ldb.LdbError.
    Feeds:   this script's main."""
    samdb, lp = open_samdb(CONF)
    op = req.get("op")
    if op == "export":
        return {**carry_people_out(samdb, req.get("bundles") or ()), "grants": read_grants(samdb),
                "host_groups": list_host_groups(samdb, lp, ""), "sudo_rules": list_sudo_rules(samdb, lp, "")}
    if op == "import":
        dry = bool(req.get("dry"))
        did = carry_people_in(samdb, req.get("data"), req["site"], int(req["gid"]), req.get("bundles") or (),
                              passwords=bool(req.get("passwords", True)), dry=dry)
        coming = [a[len("group "):] for a in did["added"] if a.startswith("group ")]
        grants = carry_grants_in(samdb, req["data"].get("grants") or [], coming, dry)   # none in an older file
        coming += [a[len("person "):] for a in did["added"] if a.startswith("person ")]
        sudo = carry_sudo_in(samdb, lp, req["site"], req["data"].get("host_groups") or [],
                             req["data"].get("sudo_rules") or [], coming, dry)
        return {"added": did["added"] + grants["added"] + sudo["added"],
                "listed": did["listed"] + grants["listed"] + sudo["listed"]}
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
