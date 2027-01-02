import datetime

from fabriclib.system.job_runs import job_runs

SAYS = {"ok": "finished", "failed": "FAILED", "running": "running since", "skipped": "skipped"}


def _at(value):
    """Purpose: a run's time for the terminal, in UTC.
    Inputs:  value — epoch seconds, or an ISO 8601 text with its offset.
    Returns: str, "2027-01-01 18:04:11 UTC".
    Fails:   ValueError for another text.
    Feeds:   show_job_runs."""
    utc = datetime.timezone.utc
    t = datetime.datetime.fromtimestamp(value, utc) if isinstance(value, int) else \
        datetime.datetime.fromisoformat(value).astimezone(utc)
    return f"{t:%Y-%m-%d %H:%M:%S} UTC"


def show_job_runs(runs=job_runs):
    """Purpose: print when fabric's scheduled jobs last ran, for `fabricctl status` (manual 1.8.9.NEW-job-runs).
    Inputs:  runs — job_runs (tests give their own).
    Returns: None; a heading and a line per job (a failed one with the command that shows why).
    Fails:   never.
    Feeds:   cli (`fabricctl status`)."""
    out = runs()
    print("\nscheduled jobs:")
    if out["error"]:
        print(f"  {out['error']}")
    elif not out["jobs"]:
        print("  none installed")
    for j in out["jobs"]:
        said = f"{SAYS[j['result']]} {_at(j['at'])}" if j["at"] else \
            SAYS["skipped"] if j["result"] == "skipped" else "not since this host started"
        print(f"  {j['name']:<20} {said}" + (f" (journalctl -u {j['name']})" if j["result"] == "failed" else ""))
