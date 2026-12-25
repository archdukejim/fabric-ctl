#!/usr/bin/env python3
"""What a client may call (clients/client_routes; manual 1.3.3.3.3): the marked routes, everything else refused, the
list a product reads, and the permissions a client can use.
    python3 tests/clients/client_routes_test.py
"""
from _checks import check, done
from fabriclib.clients.client_routes import (GET, POST, client_body_refused, client_may_call, client_permissions,
                                             client_routes)
from fabriclib.rbac.required_permission import GET as ALL_GET, POST as ALL_POST, required_permission

for route in (["version"], ["endpoints"], ["dhcp"], ["networks"], ["networks", "lan"], ["networks", "lan", "export"],
              ["ipam", "options", "lan"], ["ipam", "options", "lan", "10.0.0.0%2F24"]):
    check(f"marked: GET /v1/{'/'.join(route)}", client_may_call("GET", route))
for route in (["networks", "lan", "vlans"], ["networks", "lan", "vlans", "10"],
              ["networks", "lan", "vlans", "10", "delete"], ["networks", "lan", "subnets"],
              ["networks", "lan", "subnets", "boot"], ["networks", "lan", "subnets", "boot", "delete"],
              ["networks", "lan", "ranges"], ["networks", "lan", "ranges", "delete"], ["networks", "lan", "addresses"],
              ["networks", "lan", "addresses", "10.0.0.9"], ["networks", "lan", "addresses", "10.0.0.9", "delete"],
              ["ipam", "netboot"], ["ipam", "options"]):
    check(f"marked: POST /v1/{'/'.join(route)}", client_may_call("POST", route))
never = [("POST", r) for r in (
    ["networks", "lan", "block"], ["networks", "lan", "access", "guest"], ["ipam", "scan"], ["ipam", "scan", "record"],
    ["ipam", "scan", "request"], ["ipam", "sync"], ["ipam", "classes"], ["ipam", "option-defs"], ["apply"],
    ["pending", "hold"], ["pending", "networks", "apply"], ["people"], ["groups"], ["machines"], ["domain", "grants"],
    ["roles"], ["vault", "rotate"], ["backup", "now"], ["backup", "restore"], ["settings", "apply"],
    ["security", "raise"], ["pki", "sign"], ["pki", "issue"], ["pki", "revoke"], ["tsig"], ["jobs", "images"],
    ["dns-filter", "rules"], ["zones"], ["zones", "lan", "records"], ["dhcp", "on"], ["dhcp", "reservations"],
    ["events"], ["local-admin", "checkout"])]
never += [("GET", r) for r in (["zones"], ["tsig"], ["people"], ["audit"], ["vault"], ["backup"], ["settings"],
                               ["security"], ["pki", "ca"], ["ipam", "scan"], ["services"], ["pending"],
                               ["account"], ["domain", "grants"], ["images"], ["dns-filter"])]
for method, route in never:
    check(f"never a client's: {method} /v1/{'/'.join(route)}", not client_may_call(method, route))
check("another method, an unknown route, a longer or shorter one: not marked",
      not client_may_call("DELETE", ["networks"]) and not client_may_call("GET", ["nothing"])
      and not client_may_call("GET", ["networks", "lan", "export", "x"]) and not client_may_call("GET", []))
check("every mark is a route of the route table, so none opens what fabric-agent does not serve",
      all(m in ALL_GET for m in GET) and all(m in ALL_POST for m in POST))
check("no mark is wider than its route: none is a pattern another, unmarked route also matches",
      not [r for r in ALL_POST if client_may_call("POST", r) and r not in POST]
      and not [r for r in ALL_GET if client_may_call("GET", r) and r not in GET])
check("a client's DHCP options: a subnet's or an address's only; the domain's, a site's, a class's and none refused",
      client_body_refused(["ipam", "options"], {"scope": "subnet"}) == ""
      and client_body_refused(["ipam", "options"], {"scope": "address"}) == ""
      and all("subnet or an address only" in client_body_refused(["ipam", "options"], {"scope": s})
              for s in ("domain", "site", "class", "", None))
      and "only" in client_body_refused(["ipam", "options"], {}))
check("...and no other route's body is judged here", client_body_refused(["ipam", "netboot"], {"scope": "domain"}) == ""
      and client_body_refused(["networks", "lan", "subnets"], {}) == "")
listed = client_routes()
check("the list a product reads: every mark once, its method, its path and what it needs",
      len(listed) == len(GET) + len(POST)
      and {"method": "GET", "route": "/v1/version", "needs": "any client"} in listed
      and {"method": "GET", "route": "/v1/networks/*", "needs": "dhcp:read"} in listed
      and {"method": "POST", "route": "/v1/networks/*/subnets", "needs": "dhcp:write"} in listed
      and {"method": "GET", "route": "/v1/endpoints", "needs": "endpoints:read"} in listed
      and all(required_permission(r["method"], r["route"][4:].split("/")) for r in listed), listed)
check("the permissions a client can use are those its routes need, no other",
      client_permissions() == ["dhcp:read", "dhcp:write", "endpoints:read"], client_permissions())
done()
