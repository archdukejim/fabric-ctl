#!/usr/bin/env python3
"""A client's names (clients/client_names; manual 1.3.3.3.1): its Keycloak client and account, its actor, and the
names refused.
    python3 tests/clients/client_names_test.py
"""
from _checks import check, done, refused
from fabriclib.clients.client_names import actor_of, client_id, name_of

check("a client's Keycloak client and account are client-<name>; its actor client:<name>",
      client_id("hearth-pxe") == "client-hearth-pxe" and actor_of("hearth-pxe") == "client:hearth-pxe")
check("the name is read back from a token's azp", name_of("client-hearth-pxe") == "hearth-pxe")
check("no name from an app's client, fabric's own, a bare prefix, a name that is no label, or nothing",
      [name_of(x) for x in ("app-proxmox", "fabric-webui", "client-", "client-Bad Name", "client-a/b", None, 7)]
      == [""] * 7)
for bad, words in (("Hearth", "a DNS label"), ("a b", "a DNS label"), ("-a", "a DNS label"), ("a-", "a DNS label"),
                   ("", "a DNS label"), ("a" * 41, "a DNS label"), ("a.b", "a DNS label"), ("a:b", "a DNS label"),
                   ("fabric-agent-dc-0001", "fabric's own"), ("fabricx", "fabric's own")):
    check(f"refused: the name {bad[:24]!r} ({words})", words in refused(client_id, bad), refused(client_id, bad))
check("accepted: one character, forty, digits and dashes inside",
      client_id("a") == "client-a" and client_id("a" * 40) and client_id("pxe-2") == "client-pxe-2")
done()
