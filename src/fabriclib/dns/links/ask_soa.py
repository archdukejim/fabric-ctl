import os
import socket
import struct

SOA, IN = 6, 1
RCODES = {1: "FORMERR", 2: "SERVFAIL", 4: "NOTIMP", 9: "NOTAUTH"}


def _name(data, at):
    """Purpose: one name of a DNS message, compression followed.
    Inputs:  data — the message; at — where the name starts.
    Returns: (the name in lower case without a trailing dot, the offset after it).
    Fails:   ValueError for a name that loops or runs past the message.
    Feeds:   ask_soa."""
    labels, after, hops = [], None, 0
    while True:
        if at >= len(data) or hops > 64:
            raise ValueError("a malformed name")
        size = data[at]
        if size & 0xC0 == 0xC0:
            if at + 1 >= len(data):
                raise ValueError("a malformed name")
            after = at + 2 if after is None else after
            at, hops = (size & 0x3F) << 8 | data[at + 1], hops + 1
            continue
        if size == 0:
            return ".".join(labels).lower(), at + 1 if after is None else after
        labels.append(data[at + 1:at + 1 + size].decode("ascii", "replace"))
        at, hops = at + 1 + size, hops + 1


def ask_soa(zone, server, port=53, timeout=3):
    """Purpose: ask one DNS server for a zone's SOA record, to tell whether it holds the zone (manual 1.4.1.14).
             Recursion is asked for: another fabric answers on port 53 through its own filter's resolver.
    Inputs:  zone — the zone's name; server — IPv4 address; port — int; timeout — seconds for the reply.
    Returns: "held" (its answer is the zone's own SOA), "silent" (no reply in time, or the port is closed), "refused"
             (REFUSED: it does not let this host ask), "other" (it answered, with no such zone), or "failed: <code>".
    Fails:   never (a network error is "silent", a malformed reply "failed: ...").
    Feeds:   link_warnings."""
    ident = os.urandom(2)
    question = (b"".join(bytes([len(p)]) + p.encode("ascii") for p in zone.split(".")) + b"\0"
                + struct.pack(">HH", SOA, IN))
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.connect((server, port))                  # a closed port is then an error at once, not a timeout
            s.send(ident + struct.pack(">HHHHH", 0x0100, 1, 0, 0, 0) + question)
            data = s.recv(4096)
            if data[:2] != ident:
                return "failed: a reply to another question"
    except OSError:
        return "silent"
    try:
        flags, _, answers = struct.unpack(">HHH", data[2:8])
        code = flags & 0x0F
        if code == 5:
            return "refused"
        if code not in (0, 3):
            return f"failed: {RCODES.get(code, f'code {code}')}"
        _, at = _name(data, 12)
        at += 4
        for _ in range(answers):
            owner, at = _name(data, at)
            rtype, _, _, size = struct.unpack(">HHIH", data[at:at + 10])
            if rtype == SOA and owner == zone:
                return "held"
            at += 10 + size
    except (ValueError, struct.error):
        return "failed: a malformed reply"
    return "other"
