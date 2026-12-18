import json
import subprocess

from fabriclib.common.errors import ValidationError

NETWORK = "other_apps"
LABEL = "org.fabric.network=other_apps"


def _inspect(name, run):
    """Purpose: a Docker network's description, or None when there is no such network.
    Inputs:  name — the network; run — subprocess.run.
    Returns: dict (docker network inspect's first entry) or None.
    Fails:   never.
    Feeds:   ensure_apps_network."""
    res = run(["docker", "network", "inspect", name], capture_output=True, text=True)
    if res.returncode != 0:
        return None
    try:
        return (json.loads(res.stdout) or [None])[0]
    except ValueError:
        return None


def ensure_apps_network(v, run=subprocess.run):
    """Purpose: the Docker network the owner's apps join, `other_apps` (manual 1.8.10.4), made by fabric with its
             subnet, and nginx on it at ip_nginx_apps; done once an app is set.
    Inputs:  v — the settings (other_apps_subnet, ip_nginx_apps, checked by check_apps_subnet); run — subprocess.run
             (tests).
    Returns: {"created": bool, "connected": bool (nginx joined it now)}.
    Fails:   ValidationError, nothing changed: a network of that name fabric did not make (no fabric label), or one
             with another subnet; another Docker network on the same subnet; Docker refusing to make it or to connect
             nginx.
    Feeds:   proxy/apply_apps."""
    subnet = str(v.get("other_apps_subnet") or "10.255.1.0/24")
    have = _inspect(NETWORK, run)
    created = False
    if have is not None:
        if (have.get("Labels") or {}).get("org.fabric.network") != NETWORK:
            raise ValidationError(f"a Docker network named {NETWORK} already exists and fabric did not make it: "
                                  "rename or remove it, then apply again")
        subnets = [c.get("Subnet") for c in ((have.get("IPAM") or {}).get("Config") or [])]
        if subnet not in subnets:
            raise ValidationError(f"the {NETWORK} network has the subnet {', '.join(map(str, subnets)) or 'none'}, not "
                                  f"other_apps_subnet {subnet}: remove it once no app is on it, then apply again")
    else:
        ls = run(["docker", "network", "ls", "-q"], capture_output=True, text=True)
        for nid in ls.stdout.split():
            other = _inspect(nid, run) or {}
            for c in (other.get("IPAM") or {}).get("Config") or []:
                if c.get("Subnet") == subnet:
                    raise ValidationError(f"other_apps_subnet {subnet} is already the Docker network "
                                          f"{other.get('Name')}'s: pick another")
        res = run(["docker", "network", "create", "--driver", "bridge", "--subnet", subnet, "--label", LABEL, NETWORK],
                  capture_output=True, text=True)
        if res.returncode != 0:
            raise ValidationError(f"Docker did not make the {NETWORK} network: {(res.stderr or res.stdout).strip()}")
        created = True
        have = _inspect(NETWORK, run) or {}
    connected = False
    on = {c.get("Name") for c in (have.get("Containers") or {}).values()}
    running = run(["docker", "container", "inspect", "nginx"], capture_output=True, text=True).returncode == 0
    if running and "nginx" not in on:
        res = run(["docker", "network", "connect", "--ip", str(v.get("ip_nginx_apps") or "10.255.1.10"), NETWORK,
                   "nginx"], capture_output=True, text=True)
        if res.returncode != 0:
            raise ValidationError(f"nginx could not join {NETWORK}: {(res.stderr or res.stdout).strip()}")
        connected = True
    return {"created": created, "connected": connected}
