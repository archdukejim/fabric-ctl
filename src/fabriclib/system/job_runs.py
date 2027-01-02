import json
import subprocess

from fabriclib.common.paths import CERT_RENEWAL_FILE

# fabric's timers and what each does, for people (deploy/install_timers installs them, backup/ its own)
JOBS = {"fabric-certs": "Renews the service certificates that are due",
        "fabric-grants": "Brings the access grants in line with the directory",
        "fabric-machines": "Sorts Windows machines that joined themselves",
        "fabric-host-managed": "Keeps this host's own management as the domain says",
        "fabric-local-admin": "Checks this host's local-admin account",
        "fabric-db-rotate": "Changes the database passwords that are due",
        "fabric-sizing": "Works out whether the host is big enough",
        "fabric-dhcp-names": "Removes DHCP names left behind",
        "fabric-plan-watch": "Brings DHCP in line with the address plan",
        "fabric-dns-lists": "Fetches the DNS filter's lists",
        "fabric-dns-log": "Reads the resolver's query log",
        "fabric-backup": "Makes the scheduled backup"}
PROPERTIES = ("Id", "LoadState", "ActiveState", "Result", "ExecMainStartTimestamp", "ExecMainExitTimestamp")


def _epoch(text):
    """Purpose: a time as `systemctl show --timestamp=unix` writes it.
    Inputs:  text — "@1790000000", or "" or "n/a" when there is none.
    Returns: int seconds since the epoch, or None.
    Fails:   never.
    Feeds:   _row."""
    return int(text[1:]) if text.startswith("@") and text[1:].isdigit() else None


def _row(name, unit):
    """Purpose: one job from its service's properties.
    Inputs:  name — a key of JOBS; unit — {property: value}.
    Returns: {"name", "what", "at" (epoch or None: not since the host started), "result": "ok" | "failed" | "running" |
             "skipped" (its condition said no: setup working, or fabric stopped) | ""}.
    Fails:   never.
    Feeds:   job_runs."""
    at = _epoch(unit.get("ExecMainExitTimestamp", "")) or _epoch(unit.get("ExecMainStartTimestamp", ""))
    if unit.get("ActiveState") == "activating":
        at, result = _epoch(unit.get("ExecMainStartTimestamp", "")) or at, "running"
    elif unit.get("Result") == "exec-condition":
        result = "skipped"
    elif unit.get("Result", "success") != "success":
        result = "failed"
    else:
        result = "ok" if at else ""
    return {"name": name, "what": JOBS[name], "at": at, "result": result}


def _renewal(path):
    """Purpose: the last certificate renewal as it recorded itself: systemd forgets it when the host restarts.
    Inputs:  path — CERT_RENEWAL_FILE (or a test's).
    Returns: (when: ISO 8601 text, ok: bool), or None without a readable record.
    Fails:   never.
    Feeds:   job_runs."""
    try:
        with open(path) as f:
            last = json.load(f)
        return (last["when"], bool(last.get("ok", True))) if last.get("when") else None
    except (OSError, ValueError, AttributeError, KeyError):
        return None


def job_runs(names=tuple(JOBS), run=subprocess.run, renewal=CERT_RENEWAL_FILE):
    """Purpose: when each of fabric's scheduled jobs last ran and how it ended (manual 1.8.9.NEW-job-runs), read from
             systemd now: the jobs write nothing for it.
    Inputs:  names — keys of JOBS; run — subprocess.run (tests); renewal — the certificate renewal's record, used when
             systemd has no run of it.
    Returns: {"jobs": [{"name", "what", "at" (epoch, ISO 8601 text, or None), "result"}] of the jobs installed here,
             failed ones first, "error": "" or why systemd could not be asked}.
    Fails:   never.
    Feeds:   agent route GET /v1/job-runs (the Overview), system/show_job_runs, ipam/sync/sync_status."""
    try:
        res = run(["systemctl", "show", "--timestamp=unix", f"--property={','.join(PROPERTIES)}",
                   *(f"{n}.service" for n in names)], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError) as e:
        return {"jobs": [], "error": f"systemd could not be asked: {e}"}
    if res.returncode:
        return {"jobs": [], "error": f"systemd could not be asked: {(res.stderr or '').strip()[:200]}"}
    units = {}
    for block in (res.stdout or "").split("\n\n"):
        unit = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        units[unit.get("Id", "").removesuffix(".service")] = unit
    jobs = [_row(n, units[n]) for n in names if units.get(n, {}).get("LoadState") == "loaded"]
    for job in jobs:
        kept = _renewal(renewal) if job["name"] == "fabric-certs" and not job["at"] else None
        if kept:
            job.update(at=kept[0], result="ok" if kept[1] else "failed")
    return {"jobs": sorted(jobs, key=lambda j: j["result"] != "failed"), "error": ""}
