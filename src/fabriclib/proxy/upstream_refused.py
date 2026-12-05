import ipaddress
import re

from fabriclib.proxy.constants import FABRIC_CONTAINERS

HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9_-]{0,62})(?:\.[A-Za-z0-9](?:[A-Za-z0-9_-]{0,62}))*$")


def upstream_refused(host, v, served=()):
    """Purpose: why a proxied app's upstream is refused (manual 1.8.10.5): it must be a container's name on
             `other_apps` or an address or name on the LAN, never one of fabric's containers or their names, an
             address on fabric's own network, the host's own addresses or loopback (an app on the host joins
             `other_apps` instead).
    Inputs:  host — the upstream's host as given; v — the settings (fabric_subnet, ip_*, hostname_*, host_ip,
             domain); served — the addresses fabric's pages are served on (dhcp_served's full_addrs).
    Returns: str, why it is refused; "" when it is allowed.
    Fails:   never.
    Feeds:   proxy/normalize_proxied_apps."""
    host = str(host or "").strip()
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is None:
        if not HOST_RE.match(host):
            return f"{host!r} is not a container name, host name or IP address"
        low = host.lower().rstrip(".")
        first, _, rest = low.partition(".")             # Docker answers <container> and <container>.<network>
        if first in FABRIC_CONTAINERS and rest in ("", "fabric_net", "other_apps"):
            return f"{host} is one of fabric's own containers"
        own = {str(v.get(k) or "").strip().lower().rstrip(".") for k in v if str(k).startswith("hostname_")}
        hostname = str(v.get("hostname") or "").strip().lower()
        domain = str(v.get("domain") or "").strip().lower().rstrip(".")
        if low in own - {""} or low in (hostname, f"{hostname}.{domain}", "localhost"):
            return f"{host} is one of fabric's own names or this host's: an app on this host joins other_apps"
        return ""
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local:
        return f"{host} is not an address an app can be reached at"
    try:
        fabric = ipaddress.ip_network(str(v.get("fabric_subnet") or "10.255.0.0/24"), strict=False)
    except ValueError:
        fabric = None
    if fabric is not None and ip.version == fabric.version and ip in fabric:
        return f"{host} is on fabric's own network (fabric_subnet {fabric}), which no app may reach"
    mine = {str(v.get("host_ip") or "").strip(), str(v.get("ip_nginx_apps") or "").strip(), *map(str, served)}
    if host in mine - {""}:
        return f"{host} is this host's own address: an app on this host joins other_apps"
    return ""
