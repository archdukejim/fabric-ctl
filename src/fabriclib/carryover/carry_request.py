import json
import subprocess

from fabriclib.common.errors import ValidationError


def carry_request(request, container="samba"):
    """Purpose: one operation of the carry-over inside the DC (src/containers/samba/carry_tool.py, manual
             1.3.7.16.2), the request on stdin: people's password hashes never reach a command line, a log or an
             error message.
    Inputs:  request — dict (carry_tool's request: op, and for an import the data); container — the DC's container.
    Returns: the operation's result (JSON-decoded).
    Fails:   ValidationError with the DC's refusal or "the domain controller is not running" (docker's own words
             only, never the request); subprocess.TimeoutExpired after 30 minutes.
    Feeds:   carryover/dump_people, carryover/carry_people."""
    res = subprocess.run(["docker", "exec", "-i", "-e", "PYTHONDONTWRITEBYTECODE=1", container,
                          "python3", "/fabric/carry_tool.py"], input=json.dumps(request), capture_output=True,
                         text=True, timeout=1800)
    if res.returncode != 0 or not res.stdout.strip():
        raise ValidationError("the domain controller is not running" if "is not running" in res.stderr
                              or "No such container" in res.stderr
                              else f"the domain controller's carry-over tool failed (exit {res.returncode})")
    out = json.loads(res.stdout.strip().splitlines()[-1])
    if "error" in out:
        raise ValidationError(out["error"])
    return out["result"]
