"""Who may do what in fabric (design 2.1.6.1). Each permission is a Keycloak
realm role named PREFIX + name ("fabric:dns:write"); each bundle is a
composite realm role of permissions, granted to directory groups. The
fabric-agent checks every request against these (required_permission.py);
the web UI only hides what the user cannot do."""
PREFIX = "fabric:"

PERMISSIONS = {
    "status:read": "see the services' health (Overview)",
    "endpoints:read": "read where this site's services are: sign-in, ACME, the root CA, DNS, LDAP and time "
                      "(1.3.3.5)",
    "dns:read": "see zones, records, reverse zones and TSIG key names",
    "dns:write": "add and remove DNS records, apply DNS changes",
    "tsig:manage": "create, rotate, edit the names of and delete TSIG keys",
    "dns:filter": "manage the DNS filter (lists, rules, client groups) and see its statistics",
    "dns:querylog": "read the DNS query log: which client looked up which name (admin bundle only, 2.1.12.4)",
    "dhcp:read": "see DHCP subnets, reservations and leases",
    "dhcp:write": "add and remove DHCP reservations",
    "pki:read": "see the CA and issued certificates; inspect a CSR or certificate",
    "pki:issue": "issue key + certificate pairs, convert to .p12",
    "pki:sign": "sign uploaded CSRs",
    "pki:revoke": "revoke issued certificates (published in the CRL at once, 2.1.5.10)",
    "pki:link-device": "link a certificate to a device",
    "pki:settings": "set certificate lifetimes and renewal (PKI → Lifetimes, held for PKI's Apply, 2.1.5.14)",
    "devices:read": "see devices and device roles",
    "devices:enroll": "add devices",
    "devices:admin": "change, disable and delete devices",
    "roles:admin": "create, change and delete device roles",
    "radius:read": "see 802.1X (FreeRADIUS) state",
    "radius:admin": "change 802.1X settings",
    "people:read": "see realm users",
    "people:create": "create realm users",
    "people:reset": "reset a user's sign-in (password, TOTP), or unlock a locked-out one",
    "people:edit": "change a person's details: names, contact, organisation, manager",
    "people:disable": "disable a user's sign-in everywhere at once, or enable it again",
    "people:remove": "remove a user and revoke their certificates",
    "people:groups": "change which groups a user is in",
    "domain:read": "see the domain: its controller, password policy, machines and Group Policy settings",
    "domain:admin": "change the domain's password policy (2.1.2.22; admins only)",
    "groups:admin": "create and delete groups, set a group's managers; make, change and remove grants (1.6.12.11, "
                    "1.6.13; the Directory Administrators)",
    "ous:admin": "create, rename and delete the admin's own OUs; move a computer between OUs (with machines:admin)",
    "machines:admin": "pre-create, disable, enable and remove the site's machines; its host groups and their machines",
    "sudo:admin": "add and remove the site's sudo rules on its Linux machines (admin bundle, 1.6.11.7)",
    "gpo:admin": "set and clear policies in the site's admin settings GPO, and who may sign in to its machines",
    "federation:read": "see the federation: sites, DC replication and conflicts, limits, the address plan",
    "vault:status": "see OpenBao's state and unlock methods",
    "vault:unlock": "add, test, remove unlock methods; rotate the vault key",
    "audit:read": "read the audit log",
    "system:admin": "services, updates and settings",
    "images:update": "update a service's container image, or roll it back (2.1.8.3)",
    "security:raise": "raise sign-in security: second factors, the web console's client certificate (2.1.6.27)",
    "proxy:read": "see the proxied apps, their state and the nginx files they render to (1.8.10.12)",
    "proxy:write": "add, change, turn off and remove proxied apps, and apply them (a custom nginx section also takes "
                   "Domain Admins, 1.8.10.12)",
    "settings:admin": "change setup's choices that are not sensitive in the setup wizard, export and import its "
                      "settings file (2.1.8.7)",
    "theme:site": "set the site's theme: the pages fabric serves, and the console of whoever has none of their own "
                  "(1.8.6.16; the Directory Administrators)",
}

_READ = ["status:read", "endpoints:read", "dns:read", "dhcp:read", "pki:read", "devices:read", "radius:read",
         "people:read", "domain:read", "federation:read", "vault:status",
         "audit:read", "proxy:read"]

# the web console's admin role (webui_admin_role, 2.1.6.33)
ADMIN_ROLE = "fabric-console-admin"

# bundle -> permissions. "admin" is the web UI admin role (webui_admin_role, default ADMIN_ROLE).
BUNDLES = {
    "admin": sorted(PERMISSIONS),
    "fabric-auditor": _READ,
    "fabric-network-operator": ["status:read", "endpoints:read", "dns:read", "dns:write", "tsig:manage",
                                "dns:filter", "dhcp:read", "dhcp:write",
                                "pki:read", "vault:status"],
    "fabric-equipment-operator": ["status:read", "endpoints:read", "dns:read", "pki:read", "pki:link-device",
                                  "devices:read", "devices:enroll", "devices:admin", "roles:admin", "radius:read",
                                  "radius:admin", "domain:read", "machines:admin", "ous:admin"],
    "fabric-pki-operator": ["status:read", "endpoints:read", "pki:read", "pki:issue", "pki:sign", "pki:revoke",
                            "pki:link-device", "pki:settings", "devices:read"],
    "fabric-helpdesk": ["status:read", "endpoints:read", "dns:read", "pki:read", "devices:read", "devices:enroll",
                        "people:read", "people:create", "people:reset", "people:disable", "people:edit",
                        "domain:read"],
}
