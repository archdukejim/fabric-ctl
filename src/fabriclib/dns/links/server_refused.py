import ipaddress

from fabriclib.system.host_networks import host_networks


def server_refused(v, address, networks=None):
    """Purpose: why an address cannot be a linked zone's server (manual 1.4.1.14), if it cannot: the resolver would ask
             itself, fabric's own containers, or nobody.
    Inputs:  v — settings (host_ip, fabric_subnet, other_apps_subnet); address — an IPv4 address (read_link's);
             networks — host_networks' answer (default: read now).
    Returns: the reason (str), or "" when it may be.
    Fails:   never.
    Feeds:   check_links, check_new_link, check_edited_link."""
    ip = ipaddress.IPv4Address(address)
    mine = {str(i.ip) for nets in (host_networks() if networks is None else networks).values() for i in nets}
    if ip.is_loopback:
        return "it is a loopback address: the other server's own address is needed"
    if ip.is_multicast:
        return "it is a multicast address, not a server's"
    if ip.is_unspecified or ip.is_reserved:
        return "it is not a server's address"
    if address == str(v.get("host_ip") or "") or address in mine:
        return "it is this host's own address"
    for key in ("fabric_subnet", "other_apps_subnet"):
        try:
            if v.get(key) and ip in ipaddress.ip_network(str(v[key]), strict=False):
                return f"it is in fabric's container network {v[key]} ({key})"
        except ValueError:                      # a network that is none: its own check says so
            continue
    return ""
