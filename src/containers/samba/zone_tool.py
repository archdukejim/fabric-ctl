"""The publisher's entry point inside the DC (manual 1.4.1.15.2), run as root on its own database (no credentials, no
network) by fabriclib/dns/ad_zone/zone_request:
    docker exec -i samba python3 /fabric/zone_tool.py < request.json
The request on stdin: {"op": "publish", "records": {name: [[type, value], ...]}} | {"op": "status"} |
{"op": "holders"}. Prints one JSON object: {"result": ...} or {"error": message} (exit 0 either way)."""
import json
import sys

from all_machines import all_machines
from open_samdb import open_samdb
from publish_zone import publish_zone
from read_zone import read_zone
from zone_published import read_published

CONF = "/data/etc/smb.conf"


def run(req):
    """Purpose: one operation.
    Inputs:  req — the request (above).
    Returns: publish: publish_zone's result. status: {"records": name -> sorted [type, value] the zone holds for
             each name the publisher wrote}. holders: {"machines": the joined machines' names, "ad": the other
             names of the zone the publisher did not write}.
    Fails:   ValueError for an unknown operation or a record that cannot be packed; ldb.LdbError.
    Feeds:   this script's main."""
    samdb, lp = open_samdb(CONF)
    op = req.get("op")
    if op == "publish":
        return publish_zone(samdb, lp, req.get("records") or {})
    held, mine = read_zone(samdb, lp.get("realm").lower()), read_published(samdb)
    if op == "status":
        return {"records": {n: sorted([k, v] for k, v, _ in held.get(n, [])) for n in sorted(mine)}}
    if op == "holders":
        machines = sorted(str(m["sAMAccountName"][0]).rstrip("$").lower()
                          for m in all_machines(samdb, attrs=["sAMAccountName"]))
        return {"machines": machines, "ad": sorted(set(held) - mine - set(machines))}
    raise ValueError(f"unknown operation {op}")


def main():
    """Purpose: read the request, print the result or the refusal as one JSON line.
    Inputs:  stdin.
    Returns: None.
    Fails:   json.JSONDecodeError for a request that is not JSON.
    Feeds:   docker exec."""
    try:
        print(json.dumps({"result": run(json.load(sys.stdin))}))
    except ValueError as e:
        print(json.dumps({"error": str(e)}))


if __name__ == "__main__":
    main()
