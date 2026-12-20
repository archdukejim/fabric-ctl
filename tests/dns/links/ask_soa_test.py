#!/usr/bin/env python3
"""A linked server asked whether it holds its zone (`dns/links/ask_soa`, `link_warnings`; manual 1.4.1.14): each answer a
server can give, from a stand-in on a local UDP port; and what is said about it. The zones suite asks real servers.

    python3 tests/dns/links/ask_soa_test.py
"""
import os
import socket
import struct
import sys
import threading

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, os.path.join(REPO, "src"))
from fabriclib.dns.links.ask_soa import ask_soa  # noqa: E402
from fabriclib.dns.links.link_warnings import _ask  # noqa: E402

FAILED = 0


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {detail}"))


def wire(name):
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"


def reply(question, rcode=0, owner=b"\xc0\x0c", rtype=6, answers=1):
    """A reply to question: one record of rtype owned by owner (a pointer to the question's name by default)."""
    data = b"\xc0\x0c\xc0\x0c" + struct.pack(">IIIII", 1, 2, 3, 4, 5)
    rr = owner + struct.pack(">HHIH", rtype, 1, 60, len(data)) + data
    return question[:2] + struct.pack(">HHHHH", 0x8580 | rcode, 1, answers, 0, 0) + question[12:] + rr * answers


def ask(answer, zone="lab.home.lan"):
    """ask_soa against a stand-in that answers one question with answer(question), or nothing."""
    seen = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        s.settimeout(3)

        def serve():
            q, peer = s.recvfrom(4096)
            seen.append(q)
            text = answer(q)
            if text is not None:
                s.sendto(text, peer)
        t = threading.Thread(target=serve)
        t.start()
        got = ask_soa(zone, "127.0.0.1", s.getsockname()[1], timeout=1)
        t.join()
    return got, seen[0]


got, q = ask(reply)
check("positive: the zone's own SOA: held; asked for the SOA, recursion wanted (another fabric answers through its "
      "resolver)", got == "held" and q[12:] == wire("lab.home.lan") + b"\0\x06\0\x01" and q[2:4] == b"\x01\0", (got, q))
check("positive: a CNAME before the SOA, names compressed and capitals: still held",
      ask(lambda q: reply(q, owner=b"\x03LAB\xc0\x10"))[0] == "held")
for what, answer, want in (
        ("REFUSED", lambda q: reply(q, rcode=5, answers=0), "refused"),
        ("no such name", lambda q: reply(q, rcode=3, answers=0), "other"),
        ("an answer with no record", lambda q: reply(q, answers=0), "other"),
        ("the SOA of a zone above", lambda q: reply(q, owner=b"\xc0\x10"), "other"),
        ("another type", lambda q: reply(q, rtype=2), "other"),
        ("SERVFAIL", lambda q: reply(q, rcode=2, answers=0), "failed: SERVFAIL"),
        ("a code with no name here", lambda q: reply(q, rcode=8, answers=0), "failed: code 8"),
        ("another question's id", lambda q: b"\0\0" + reply(q)[2:] if q[:2] != b"\0\0" else b"\1\1" + reply(q)[2:],
         "failed: a reply to another question"),
        ("a reply cut short", lambda q: reply(q)[:-30], "failed: a malformed reply"),
        ("a name that points at itself", lambda q: q[:2] + struct.pack(">HHHHH", 0x8580, 1, 1, 0, 0) + b"\xc0\x0c",
         "failed: a malformed reply"),
        ("nothing", lambda q: None, "silent")):
    got = ask(answer)[0]
    check(f"negative: {what}: {want}", got == want, got)
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.bind(("127.0.0.1", 0))
    closed = s.getsockname()[1]
check("negative: a closed port: silent", ask_soa("lab.home.lan", "127.0.0.1", closed, timeout=1) == "silent")

LINK = [{"zone": "lab.home.lan", "addresses": ["192.168.1.9", "192.168.1.10"], "port": 53}]
check("held by both: nothing to say", _ask(LINK, probe=lambda *a: "held") == [])
for state, word in (("silent", "no answer from 192.168.1.9"), ("refused", "192.168.1.9 refuses this host's questions"),
                    ("other", "192.168.1.9 answers, but does not hold this zone"), ("failed: SERVFAIL", "(SERVFAIL)")):
    lines = _ask(LINK, probe=lambda zone, server, port, s=state: s if server.endswith(".9") else "held")
    check(f"{state}: one warning, for that server, starting with the zone",
          len(lines) == 1 and word in lines[0] and lines[0].startswith("lab.home.lan: "), lines)
check("a server that keeps this host out: what to open there is said",
      all("security.firewall_allow" in _ask(LINK, probe=lambda *a, s=s: s)[0] for s in ("silent", "refused")))
check("another port is named", "192.168.1.9 port 5353" in _ask([{**LINK[0], "port": 5353}], probe=lambda *a: "silent")[0])

print(f"\n{'all passed' if not FAILED else f'{FAILED} failed'}")
sys.exit(1 if FAILED else 0)
