from fabriclib.ipam.options.watch_state import load_watch_state
from fabriclib.system.job_runs import job_runs


def sync_status(v, load=load_watch_state, runs=job_runs):
    """Purpose: what the plan poll last reported, shown beside the Sync now button (decision 2.1.10.29, manual
             1.10.4.28.2): when it last rendered Kea, the DC's USN it last saw, and whether the plan's published names
             or subnets wait for an apply or Sync now (DNS pending). Read from what the poll keeps; the DC is not asked.
    Inputs:  v — fabric vars (install_kea); load — load_watch_state (tests give their own); runs — job_runs (the
             poll's last run, from systemd: 1.8.9.NEW-job-runs).
    Returns: {"kea" (bool: Kea installed here), "polled" (bool: the poll has run since the last reset), "usn",
             "rendered" (when the poll last rendered Kea, "" never), "ran" (when it last ran, epoch; None: not since the
             host started), "dns_pending" (bool)}.
    Fails:   OSError other than a missing file (load_watch_state).
    Feeds:   ipam/networks_overview (the Networks tab's Sync now card)."""
    if not v.get("install_kea"):
        return {"kea": False, "polled": False, "usn": None, "rendered": "", "ran": None, "dns_pending": False}
    state, dns = load("plan-watch"), load("plan-dns")
    ran = next((j["at"] for j in runs(("fabric-plan-watch",))["jobs"]), None)
    return {"kea": True, "polled": bool(state), "usn": state.get("usn"), "rendered": state.get("rendered") or "",
            "ran": ran,
            "dns_pending": bool(state.get("dns")) and state["dns"] != dns.get("dns")}
