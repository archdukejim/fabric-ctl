import json
import subprocess

NETWORK = "other_apps"


def remove_apps_network(run=subprocess.run):
    """Purpose: take away the `other_apps` network once no app is set, or at uninstall (manual 1.8.10.4): nginx leaves
             it, and it is removed unless the owner's containers are still on it, which are named and never stopped.
    Inputs:  run — subprocess.run (tests).
    Returns: {"removed": bool, "left": [names of the containers that keep it]}; nothing done when there is no such
             network, or it is not fabric's (no fabric label).
    Fails:   never (Docker's refusals are reported through "left" or a False "removed").
    Feeds:   proxy/apply_apps, setup/uninstall."""
    res = run(["docker", "network", "inspect", NETWORK], capture_output=True, text=True)
    if res.returncode != 0:
        return {"removed": False, "left": []}
    try:
        net = (json.loads(res.stdout) or [{}])[0]
    except ValueError:
        return {"removed": False, "left": []}
    if (net.get("Labels") or {}).get("org.fabric.network") != NETWORK:
        return {"removed": False, "left": []}
    names = sorted(c.get("Name") for c in (net.get("Containers") or {}).values() if c.get("Name"))
    if "nginx" in names:
        run(["docker", "network", "disconnect", NETWORK, "nginx"], capture_output=True, text=True)
        names.remove("nginx")
    if names:
        return {"removed": False, "left": names}
    gone = run(["docker", "network", "rm", NETWORK], capture_output=True, text=True).returncode == 0
    return {"removed": gone, "left": []}
