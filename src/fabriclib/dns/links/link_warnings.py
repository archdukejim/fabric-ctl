import json
import os
import subprocess
import sys

from fabriclib.dns.links.ask_soa import ask_soa

LET_IN = "the other fabric must let this host in: its LAN, or its security.firewall_allow"


def _ask(links, probe=ask_soa):
    """Purpose: each link's servers asked for its zone, from this process.
    Inputs:  links — linked_zones' entries; probe — ask_soa (tests give their own).
    Returns: list of str, one per server that does not answer for its zone.
    Fails:   never.
    Feeds:   link_warnings, this file's __main__."""
    out = []
    for link in links:
        for server in link["addresses"]:
            at = server if link["port"] == 53 else f"{server} port {link['port']}"
            got = probe(link["zone"], server, link["port"])
            if got == "silent":
                out.append(f"{link['zone']}: no answer from {at}: it may be down, or {LET_IN}")
            elif got == "refused":
                out.append(f"{link['zone']}: {at} refuses this host's questions: {LET_IN}")
            elif got == "other":
                out.append(f"{link['zone']}: {at} answers, but does not hold this zone: check the address and the name")
            elif got != "held":
                out.append(f"{link['zone']}: {at} could not answer for it ({got[len('failed: '):]})")
    return out


def link_warnings(links, outside=False):
    """Purpose: whether the linked servers hold their zones (manual 1.4.1.14): each address asked for the zone's SOA. A
             server that does not answer is a warning, never a refusal: the other side may not be up yet.
    Inputs:  links — linked_zones' entries; outside — True from fabric-agent, whose sandbox reaches only this host and
             fabric_net: asked then from a transient systemd unit, as doctor's checks are (setup/doctor_report).
    Returns: list of str, each naming the zone and the server; [] when every server holds its zone.
    Fails:   never (a unit that does not run is itself a warning).
    Feeds:   add_link, edit_link; setup/verify_install (`fabricctl doctor`)."""
    if not links or not outside:
        return _ask(links)
    lib = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
    try:
        res = subprocess.run(["systemd-run", "--wait", "--pipe", "--collect", "--quiet", f"--setenv=PYTHONPATH={lib}",
                              sys.executable, "-m", "fabriclib.dns.links.link_warnings", json.dumps(links)],
                             capture_output=True, text=True, timeout=60)
        return [str(line) for line in json.loads(res.stdout.strip().splitlines()[-1])]
    except (OSError, subprocess.TimeoutExpired, ValueError, IndexError):
        return [f"{links[0]['zone']}: the linked server could not be asked from here: sudo fabricctl doctor asks it"]


if __name__ == "__main__":                    # the transient unit: the warnings as one JSON line
    print(json.dumps(_ask(json.loads(sys.argv[1]))))
