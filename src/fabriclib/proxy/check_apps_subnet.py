import ipaddress

from fabriclib.common.errors import ValidationError
from fabriclib.ipam.subnet_collision import subnet_collision


def check_apps_subnet(v, host_nets=None, plan_subnets=None):
    """Purpose: the `other_apps` network's claims (manual 1.8.10.4, 1.2.13; global Rule 9): its subnet collides with
             nothing of the site's, and nginx's address in it is a host address of it.
    Inputs:  v — the settings, DHCP already normalized: other_apps_subnet, ip_nginx_apps, fabric_subnet, dhcp
             (subnets); host_nets — host_networks()' {interface: [IPv4Interface]}, or None when not on the host;
             plan_subnets — kept_plan_subnets()' list, or None when not known.
    Returns: None.
    Fails:   ValidationError saying what it collides with: not an IPv4 network, or smaller than a /29; overlapping
             fabric_subnet, a network of this host, a DHCP subnet or a subnet of the address plan; ip_nginx_apps not a
             host address in it, or its gateway (the first address, Docker's).
    Feeds:   deploy/check_settings (once an app is set)."""
    raw = v.get("other_apps_subnet") or "10.255.1.0/24"
    try:
        net = ipaddress.IPv4Network(str(raw), strict=True)
    except ValueError:
        raise ValidationError(f"other_apps_subnet is not an IPv4 network address and prefix (got {raw!r})") from None
    if net.prefixlen > 29:
        raise ValidationError(f"other_apps_subnet {net} is too small: a /29 at least")
    clash = subnet_collision(net, v.get("fabric_subnet") or "10.255.0.0/24", plan_subnets)
    if clash:
        raise ValidationError(f"other_apps_subnet {clash}")
    for ifname, addrs in sorted((host_nets or {}).items()):
        for a in addrs:
            if a.network == net and a.ip == net.network_address + 1:
                continue                            # other_apps' own bridge, once fabric has made it
            if a.network.overlaps(net) and not a.ip.is_loopback:
                raise ValidationError(f"other_apps_subnet {net} overlaps this host's network {a.network} on {ifname}")
    for s in (v.get("dhcp") or {}).get("subnets") or []:
        try:
            other = ipaddress.ip_network(str(s.get("subnet") or s.get("cidr")), strict=False)
        except ValueError:
            continue
        if net.overlaps(other):
            raise ValidationError(f"other_apps_subnet {net} overlaps the DHCP subnet {other}")
    raw_ip = v.get("ip_nginx_apps") or "10.255.1.10"
    try:
        ip = ipaddress.IPv4Address(str(raw_ip))
    except ValueError:
        raise ValidationError(f"ip_nginx_apps is not an IPv4 address (got {raw_ip!r})") from None
    if ip not in net or ip in (net.network_address, net.broadcast_address, net.network_address + 1):
        raise ValidationError(f"ip_nginx_apps {ip} is not a host address in other_apps_subnet {net} (nor its gateway, "
                              f"{net.network_address + 1})")
