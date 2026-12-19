import ipaddress
import re

from fabriclib.common.errors import ValidationError
from fabriclib.dns.constants import ZONE_RE

REVERSE = re.compile(r"^[0-9a-f.]+\.(?:in-addr|ip6)\.arpa\Z")
LONGEST = 240        # "*.<zone>.fabric.rpz" must fit a DNS name (253): past it BIND does not load the filter's rules


def _addresses(value, zone):
    """Purpose: a link's servers as given, checked one by one.
    Inputs:  value — a list, or text with commas or spaces between; zone — the link's zone, for the message.
    Returns: list of one or two IPv4 addresses as text, in the order given.
    Fails:   ValidationError: none, more than two, the same one twice, or one that is not IPv4.
    Feeds:   read_link."""
    given = value if isinstance(value, list) else str(value or "").replace(",", " ").split()
    out = []
    for a in given:
        try:
            out.append(str(ipaddress.IPv4Address(str(a).strip())))
        except ValueError:
            raise ValidationError(f"{zone}: {str(a).strip() or 'an empty value'!r} is not an IPv4 address") from None
    if not 1 <= len(out) <= 2:
        raise ValidationError(f"{zone}: give the address of the server that answers it, or two (got {len(out)})")
    if len(set(out)) != len(out):
        raise ValidationError(f"{zone}: {out[0]} is given twice")
    return out


def read_link(zone, addresses, port=53):
    """Purpose: one linked zone as given, made whole and checked on its own (manual 1.4.1.14): what it means for the
             rest of the settings is link_refused's.
    Inputs:  zone — the zone's name (a trailing dot and capitals are dropped); addresses — a list, or text with
             commas or spaces between; port — int or digits; empty is 53.
    Returns: {"zone", "addresses": [IPv4 text], "port": int}.
    Fails:   ValidationError: not a DNS name of two labels or more (ZONE_RE), one the resolver could not load (longer
             than LONGEST, or under .rpz, the DNS filter's own zones), an .arpa name that is no network's
             reverse zone, no address, more than two or one that is not IPv4, a port outside 1 to 65535.
    Feeds:   linked_zones, check_new_link, check_edited_link."""
    name = str(zone or "").strip().rstrip(".").lower()
    if not ZONE_RE.match(name):
        raise ValidationError(f"{name or 'the name'!r} is not a DNS name of at least two labels "
                              "(letters, digits and '-', e.g. lab.home.lan)")
    if len(name) > LONGEST:
        raise ValidationError(f"{name[:40]}... is longer than {LONGEST} characters, the most the DNS filter takes")
    if name.endswith(".rpz"):
        raise ValidationError(f"{name} is under .rpz, the DNS filter's own zones")
    home = name == "home.arpa" or name.endswith(".home.arpa")
    if name.endswith(".arpa") and not home and not REVERSE.match(name):
        raise ValidationError(f"{name} is not the reverse zone of a network (e.g. 20.168.192.in-addr.arpa)")
    text = str(53 if port in (None, "") else port).strip()
    if not (text.isascii() and text.isdigit()) or len(text) > 5 or not 1 <= int(text) <= 65535:
        raise ValidationError(f"{name}: the port must be between 1 and 65535 (got {text[:20]!r})")
    return {"zone": name, "addresses": _addresses(addresses, name), "port": int(text)}
