#!/usr/bin/env python3
"""The roles a client may be given (clients/client_roles; manual 1.3.3.3.1): single permissions a client's routes
need; bundles and every other permission refused, with the set named.
    python3 tests/clients/client_roles_test.py
"""
from _checks import check, done, refused
from fabriclib.clients.client_roles import client_roles
from fabriclib.rbac.permissions import BUNDLES, PERMISSIONS

check("accepted: a client's permissions, with or without Keycloak's prefix, each once, sorted",
      client_roles(["fabric:dhcp:write", "dhcp:read", "dhcp:read", " endpoints:read "])
      == ["dhcp:read", "dhcp:write", "endpoints:read"] and client_roles([]) == [])
for bundle in list(BUNDLES) + ["fabric-console-admin"]:
    why = refused(client_roles, [bundle])
    check(f"refused: the bundle {bundle}, the permissions a client may hold named",
          "bundle" in why and "dhcp:read, dhcp:write, endpoints:read" in why, why)
others = sorted(set(PERMISSIONS) - {"dhcp:read", "dhcp:write", "endpoints:read"})
check(f"refused: each of fabric's other {len(others)} permissions, alone or beside an allowed one",
      all("not a role a client may hold" in refused(client_roles, [p]) for p in others)
      and all("not a role a client may hold" in refused(client_roles, ["dhcp:read", "fabric:" + p]) for p in others))
check("refused: a role that does not exist",
      "not a role a client may hold" in refused(client_roles, ["nothing:at-all"]))
done()
