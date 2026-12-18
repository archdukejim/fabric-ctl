#!/usr/bin/env python3
"""The other_apps network's claims (proxy/check_apps_subnet; manual 1.8.10.4, 1.2.13, global Rule 9): its subnet against
fabric's network, the host's networks, DHCP's subnets and the address plan; nginx's address in it.

    python3 tests/proxy/check_apps_subnet_test.py
"""
import ipaddress
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))
from fabriclib.common.errors import ValidationError  # noqa: E402
from fabriclib.proxy.check_apps_subnet import check_apps_subnet  # noqa: E402

FAILED = 0


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {detail}"))


V = {"fabric_subnet": "10.255.0.0/24", "other_apps_subnet": "10.255.1.0/24", "ip_nginx_apps": "10.255.1.10",
     "dhcp": {"subnets": [{"subnet": "192.168.20.0/24"}]}}
HOST = {"eth0": [ipaddress.ip_interface("192.168.7.53/24")], "lo": [ipaddress.ip_interface("127.0.0.1/8")]}
PLAN = [{"name": "iot", "cidr": "10.40.0.0/24"}]


def refused(over, host=HOST, plan=PLAN):
    try:
        check_apps_subnet({**V, **over}, host, plan)
    except ValidationError as e:
        return str(e)
    return ""


# covers: setting:other_apps_subnet +
# covers: setting:ip_nginx_apps +
check("positive: the defaults collide with nothing", refused({}) == "", refused({}))
check("positive: another free subnet and an address in it", refused({"other_apps_subnet": "172.30.5.0/28",
                                                                       "ip_nginx_apps": "172.30.5.2"}) == "")
own = dict(HOST, **{"br-1": [ipaddress.ip_interface("10.255.1.1/24")]})
check("positive: other_apps' own bridge, once made, is not a collision", refused({}, host=own) == "")
check("positive: off the host (no networks known), the rest is still checked", refused({}, host=None) == "")
# covers: setting:other_apps_subnet -
for over, want in [({"other_apps_subnet": "10.255.0.128/25"}, "fabric_subnet"),
                   ({"other_apps_subnet": "192.168.7.0/25", "ip_nginx_apps": "192.168.7.10"}, "this host's network"),
                   ({"other_apps_subnet": "192.168.20.0/24", "ip_nginx_apps": "192.168.20.10"}, "DHCP subnet"),
                   ({"other_apps_subnet": "10.40.0.0/23", "ip_nginx_apps": "10.40.1.10"}, "(iot) of the address plan"),
                   ({"other_apps_subnet": "10.255.1.0/30", "ip_nginx_apps": "10.255.1.2"}, "too small"),
                   ({"other_apps_subnet": "10.255.1.5/24"}, "not an IPv4 network"),
                   ({"other_apps_subnet": "apps"}, "not an IPv4 network")]:
    err = refused(over)
    check(f"negative: other_apps_subnet refused: {want}", want in err, err)
# covers: setting:ip_nginx_apps -
for ip, want in [("10.255.2.10", "not a host address"), ("10.255.1.1", "gateway"), ("10.255.1.255", "not a host"),
                 ("nginx", "not an IPv4 address")]:
    err = refused({"ip_nginx_apps": ip})
    check(f"negative: ip_nginx_apps {ip} refused", want in err, err)
print(f"\n{'all passed' if not FAILED else f'{FAILED} failed'}")
sys.exit(1 if FAILED else 0)
