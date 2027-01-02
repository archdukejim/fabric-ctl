import json
import subprocess

from fabriclib.common.errors import ValidationError


def client_request(v, request, container="samba"):
    """Purpose: one operation on the clients' accounts inside the DC (src/containers/samba/client_tool.py, manual
             1.3.3.3.1), the request on stdin, with this DC's name (the record a new account's uid comes from).
    Inputs:  v — rendered vars (dc_name); request — dict (client_tool's request: op, name, description); container —
             the DC's container (tests name their own).
    Returns: the operation's result (JSON-decoded).
    Fails:   ValidationError with the DC's refusal word for word ("a client x exists", "x is the name of a group of
             the domain …"), or "the domain controller is not running"; subprocess.TimeoutExpired after 2 minutes.
    Feeds:   add_client, list_clients, remove_client."""
    res = subprocess.run(["docker", "exec", "-i", "-e", "PYTHONDONTWRITEBYTECODE=1", container,
                          "python3", "/fabric/client_tool.py"], input=json.dumps({**request, "dc": v["dc_name"]}),
                         capture_output=True, text=True, timeout=120)
    if res.returncode != 0 or not res.stdout.strip():
        raise ValidationError("the domain controller is not running" if "is not running" in res.stderr
                              or "No such container" in res.stderr else (res.stderr.strip() or "no answer")[-300:])
    out = json.loads(res.stdout.strip().splitlines()[-1])
    if "error" in out:
        raise ValidationError(out["error"])
    return out["result"]
