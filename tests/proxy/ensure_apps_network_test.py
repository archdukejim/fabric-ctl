#!/usr/bin/env python3
"""The other_apps network (proxy/ensure_apps_network, remove_apps_network; manual 1.8.10.4): made with fabric's label and
nginx on it; a network of that name fabric did not make, or another on the same subnet, refused; removed only when none
of the owner's containers is on it. Docker is a recorded stand-in here; the sandbox makes the real one.

    python3 tests/proxy/ensure_apps_network_test.py
"""
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))
from fabriclib.common.errors import ValidationError  # noqa: E402
from fabriclib.proxy.ensure_apps_network import ensure_apps_network  # noqa: E402
from fabriclib.proxy.remove_apps_network import remove_apps_network  # noqa: E402

FAILED = 0


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {detail}"))


class R:
    def __init__(self, rc=0, out=""):
        self.returncode, self.stdout, self.stderr = rc, out, "" if rc == 0 else "docker said no"


class Docker:
    """Docker's networks as a dict: {name: {"Labels", "Subnet", "Containers": [names]}}; nginx running or not."""

    def __init__(self, nets, nginx=True):
        self.nets, self.nginx, self.calls = nets, nginx, []

    def desc(self, name):
        n = self.nets[name]
        return {"Name": name, "Labels": n.get("Labels") or {}, "IPAM": {"Config": [{"Subnet": n["Subnet"]}]},
                "Containers": {c: {"Name": c} for c in n.get("Containers", [])}}

    def __call__(self, args, **kw):
        self.calls.append(args[1:])
        if args[1:3] == ["network", "inspect"]:
            return R(0, json.dumps([self.desc(args[3])])) if args[3] in self.nets else R(1)
        if args[1:3] == ["network", "ls"]:
            return R(0, "\n".join(self.nets))
        if args[1:3] == ["network", "create"]:
            self.nets[args[-1]] = {"Labels": {"org.fabric.network": "other_apps"}, "Subnet": args[args.index("--subnet") + 1]}
            return R()
        if args[1:3] == ["container", "inspect"]:
            return R(0 if self.nginx else 1)
        if args[1:3] == ["network", "connect"]:
            self.nets[args[-2]].setdefault("Containers", []).append(args[-1])
            return R()
        if args[1:3] == ["network", "disconnect"]:
            self.nets[args[3]]["Containers"].remove(args[4])
            return R()
        if args[1:3] == ["network", "rm"]:
            self.nets.pop(args[3])
            return R()
        return R(1)


V = {"other_apps_subnet": "10.255.1.0/24", "ip_nginx_apps": "10.255.1.10"}
OURS = {"org.fabric.network": "other_apps"}

d = Docker({"fabric_net": {"Subnet": "10.255.0.0/24"}})
got = ensure_apps_network(V, d)
check("positive: made with fabric's label and the subnet; nginx joins at its address",
      got == {"created": True, "connected": True} and d.nets["other_apps"]["Labels"] == OURS
      and ["network", "connect", "--ip", "10.255.1.10", "other_apps", "nginx"] in d.calls, (got, d.calls))
got = ensure_apps_network(V, d)
check("positive: twice is the same as once (nothing made, nginx already on it)",
      got == {"created": False, "connected": False}, got)
d = Docker({}, nginx=False)
check("positive: nginx not running: the network made, nginx joins at its next start (its compose file)",
      ensure_apps_network(V, d) == {"created": True, "connected": False})

for nets, want in [({"other_apps": {"Subnet": "10.255.1.0/24"}}, "fabric did not make it"),
                   ({"other_apps": {"Subnet": "10.9.0.0/24", "Labels": OURS}}, "not other_apps_subnet"),
                   ({"mine": {"Subnet": "10.255.1.0/24"}}, "the Docker network mine's")]:
    d = Docker(nets)
    try:
        ensure_apps_network(V, d)
        err = ""
    except ValidationError as e:
        err = str(e)
    check(f"negative: refused, nothing made: {want}", want in err and not any(c[:2] == ["network", "create"]
                                                                              for c in d.calls), err)

d = Docker({"other_apps": {"Subnet": "10.255.1.0/24", "Labels": OURS, "Containers": ["nginx"]}})
check("positive: no app left: nginx leaves and the network goes", remove_apps_network(d) == {"removed": True, "left": []}
      and "other_apps" not in d.nets)
d = Docker({"other_apps": {"Subnet": "10.255.1.0/24", "Labels": OURS, "Containers": ["nginx", "grafana", "gitea"]}})
got = remove_apps_network(d)
check("negative: the owner's containers still on it: kept, each named, nothing of theirs stopped",
      got == {"removed": False, "left": ["gitea", "grafana"]} and "other_apps" in d.nets
      and not any(c[0] in ("stop", "rm") for c in d.calls), got)
d = Docker({"other_apps": {"Subnet": "10.255.1.0/24"}})
check("negative: a network of that name fabric did not make is never removed",
      remove_apps_network(d) == {"removed": False, "left": []} and "other_apps" in d.nets)
check("positive: no network: nothing to do", remove_apps_network(Docker({})) == {"removed": False, "left": []})
print(f"\n{'all passed' if not FAILED else f'{FAILED} failed'}")
sys.exit(1 if FAILED else 0)
