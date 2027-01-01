"""The products' clients inside the DC (manual 1.3.3.3.1), run as root on its own database (no credentials, no
network) by fabriclib/clients/client_request:
    docker exec -i samba python3 /fabric/client_tool.py < request.json
The request on stdin: {"op": "list"|"add"|"remove", "dc" (the DC asking, dc-NNNN), "name", "description"}. Prints one
JSON object: {"result": …} or {"error": message} (exit 0 either way). Whether a client is known, which fabric-agent
asks at every call, is grants_tool's op "client": a held process answers it."""
import json
import sys

from create_client_account import create_client_account
from list_client_accounts import list_client_accounts
from open_samdb import open_samdb
from remove_client_account import remove_client_account

CONF = "/data/etc/smb.conf"


def run(req):
    """Purpose: one operation on the clients' accounts.
    Inputs:  req — {"op", "dc", and for add and remove "name"; add: "description"}.
    Returns: list: list_client_accounts'; add: create_client_account's; remove: remove_client_account's.
    Fails:   ValueError for a request refused (its message is shown); ldb.LdbError, OSError.
    Feeds:   this script's main."""
    samdb, _ = open_samdb(CONF)
    op = req.get("op")
    if op == "list":
        return list_client_accounts(samdb)
    name = str(req.get("name", ""))
    if op == "add":
        return create_client_account(samdb, req["dc"], name, str(req.get("description") or ""))
    if op == "remove":
        return remove_client_account(samdb, name)
    raise ValueError(f"unknown operation {op}")


if __name__ == "__main__":
    try:
        print(json.dumps({"result": run(json.load(sys.stdin))}))
    except ValueError as e:                  # the tool's own refusals: shown as they are
        print(json.dumps({"error": str(e)}))
    except Exception as e:                   # anything else: its kind, for the log
        print(json.dumps({"error": f"{type(e).__name__}: {e}"}))
