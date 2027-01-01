"""One record of AD's DNS zone, between the directory's packed form (dnsp.DnssrvRpcRecord, never the RPC server's
record classes of samba.dnsserver, whose names pack differently) and the (type, value) pair the publisher compares
(manual 1.4.1.15.2)."""
import ipaddress

from samba.dcerpc import dnsp
from samba.ndr import ndr_pack, ndr_unpack

TTL = 86400              # as fabric's zone file gives every record ($TTL, bind9/data/zone.j2)
TYPES = {dnsp.DNS_TYPE_A: "A", dnsp.DNS_TYPE_AAAA: "AAAA", dnsp.DNS_TYPE_CNAME: "CNAME", dnsp.DNS_TYPE_NS: "NS",
         dnsp.DNS_TYPE_MX: "MX", dnsp.DNS_TYPE_TXT: "TXT", dnsp.DNS_TYPE_SRV: "SRV", dnsp.DNS_TYPE_SOA: "SOA"}


def _host(name):
    """Purpose: a target's name as the publisher compares it: no case, no dot at the end.
    Inputs:  name — str.
    Returns: str.
    Fails:   never.
    Feeds:   unpack_record, pack_record."""
    return str(name).rstrip(".").lower()


def unpack_record(raw):
    """Purpose: what one packed record of a DNS node is.
    Inputs:  raw — bytes, one value of a node's dnsRecord.
    Returns: (type, value) as the publisher writes them (pack_record), a type it does not write as
             ("TYPE<number>", ""), or None for a tombstone (a name AD has deleted).
    Fails:   RuntimeError from ndr_unpack for bytes that are no record.
    Feeds:   read_zone."""
    rec = ndr_unpack(dnsp.DnssrvRpcRecord, bytes(raw))
    if rec.wType == dnsp.DNS_TYPE_TOMBSTONE:
        return None
    kind = TYPES.get(rec.wType)
    if kind == "A":
        return kind, str(rec.data)
    if kind == "AAAA":
        return kind, str(ipaddress.ip_address(str(rec.data)))
    if kind in ("CNAME", "NS"):
        return kind, _host(rec.data)
    if kind == "MX":
        return kind, f"{rec.data.wPriority} {_host(rec.data.nameTarget)}"
    if kind == "SRV":
        return kind, f"{rec.data.wPriority} {rec.data.wWeight} {rec.data.wPort} {_host(rec.data.nameTarget)}"
    if kind == "TXT":
        return kind, "".join(str(s) for s in rec.data.str)
    if kind == "SOA":
        return kind, _host(rec.data.mname)
    return f"TYPE{rec.wType}", ""


def pack_record(kind, value):
    """Purpose: one record of fabric's in the directory's packed form, with fabric's TTL.
    Inputs:  kind — "A", "AAAA", "CNAME", "NS", "MX", "TXT" or "SRV"; value — str as unpack_record gives it: an
             address; a target's full name; "<preference> <target>"; the text (cut into strings of 255 bytes);
             "<priority> <weight> <port> <target>".
    Returns: bytes.
    Fails:   ValueError for a type the publisher does not write or a value that is not of its form.
    Feeds:   publish_zone."""
    kind, value = str(kind).upper(), str(value)
    rec = dnsp.DnssrvRpcRecord()
    rec.rank, rec.dwSerial, rec.dwTtlSeconds = dnsp.DNS_RANK_ZONE, 1, TTL
    numbers = {name: number for number, name in TYPES.items() if name != "SOA"}
    if kind not in numbers:
        raise ValueError(f"{kind} record {value!r}: the publisher does not write {kind} records")
    rec.wType = numbers[kind]            # first: the record's data is read by its type
    try:
        if kind == "A":
            rec.data = str(ipaddress.IPv4Address(value))
        elif kind == "AAAA":
            rec.data = str(ipaddress.IPv6Address(value))
        elif kind in ("CNAME", "NS"):
            rec.data = _host(value)
        elif kind == "MX":
            preference, target = value.split()
            rec.data = dnsp.mx()
            rec.data.wPriority, rec.data.nameTarget = int(preference), _host(target)
        elif kind == "SRV":
            priority, weight, port, target = value.split()
            rec.data = dnsp.srv()
            rec.data.wPriority, rec.data.wWeight, rec.data.wPort = int(priority), int(weight), int(port)
            rec.data.nameTarget = _host(target)
        else:
            data = value.encode()
            strings = [data[i:i + 255].decode(errors="ignore") for i in range(0, len(data), 255)] or [""]
            rec.data = dnsp.string_list()
            rec.data.count, rec.data.str = len(strings), strings
    except ValueError as e:
        raise ValueError(f"{kind} record {value!r}: {e}")
    return ndr_pack(rec)
