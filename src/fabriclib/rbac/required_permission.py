# fabric-agent routes -> the permission they need. A route not listed here is
# refused (default deny). "session" = any signed-in fabric user.
GET = {
    ("version",): "session",
    ("endpoints",): "endpoints:read",      # where the site's services are, for products (1.3.3.5)
    ("services",): "status:read", ("overview",): "status:read", ("updates",): "status:read",
    ("host-changes",): "status:read", ("relaxed-settings",): "status:read",
    ("job-runs",): "status:read",            # when fabric's timers last ran (1.8.9.NEW-job-runs)
    ("cert-warnings",): "status:read", ("sizing",): "status:read", ("reminders",): "status:read", ("images",):
    "status:read",
    ("jobs", "*"): "session",
    ("backup",): "session", ("backup", "allowed"): "session",   # Backups (1.3.7.9): fabric-agent checks Domain
    ("backup", "bundles", "*"): "session",                    # Admins itself (1.3.7.12)
    ("zones",): "dns:read", ("zones", "*"): "dns:read", ("reverse-zones",): "dns:read", ("tsig",): "dns:read",
    ("zone-links",): "dns:read",                  # zones another DNS server answers (1.4.1.14)
    ("tsig-choices", "*"): "dns:read",            # a zone's records a TSIG key's names are picked from (2.1.4.12)
    ("audit",): "audit:read",
    ("apps",): "proxy:read",                      # Proxied apps (1.8.10.12)
    ("dhcp",): "dhcp:read",
    # the address manager (manual 1.10.4.35): any site of the domain is read
    ("networks",): "dhcp:read", ("networks", "*"): "dhcp:read", ("networks", "*", "export"): "dhcp:read",
    ("ipam", "scan"): "dhcp:read",
    ("ipam", "options", "*"): "dhcp:read", ("ipam", "options", "*", "*"): "dhcp:read",
    ("dns-filter",): "dns:filter",
    ("radius",): "radius:read", ("radius", "guides"): "radius:read",
    ("pki", "ca"): "pki:read", ("pki", "issued"): "pki:read", ("pki", "acme"): "pki:read",
    ("pki", "certs"): "pki:read", ("pki", "lifetimes"): "pki:read",    # Issued (2.1.5.13), Lifetimes (2.1.5.14)
    ("devices",): "devices:read",
    ("people",): "people:read", ("people", "*"): "people:read",   # a person's page (1.6.12.4)
    ("machines",): "domain:read", ("machines", "*"): "domain:read",   # Computers and a computer's page (1.6.12.6)
    ("sites",): "domain:read",                                        # Sites (1.6.12.8)
    ("sites", "tree"): "session",          # the top bar's site selector (1.8.6.12): every site; control is per page
    ("domain",): "domain:read", ("gpo",): "domain:read", ("directory",): "domain:read",   # the Overview
    ("directory", "tree", "*", "*", "*", "*"): "domain:read",         # the directory browser (1.8.8.4)
    ("domain", "grants"): "domain:read", ("domain", "grants", "*"): "domain:read",
    ("domain", "grants", "explain", "*"): "domain:read", ("domain", "grants", "explain", "*", "*"): "domain:read",
    ("domain", "kerberos"): "domain:read", ("domain", "kerberos", "spns"): "domain:read",
    ("groups",): "domain:read", ("groups", "*"): "domain:read", ("ous",): "domain:read",
    ("account",): "session",                           # a person's own account, read-only (1.8.6.6): theirs
    ("account", "groups"): "session",                  # the groups a person manages (1.8.6.6): theirs alone
    ("pending",): "session", ("pending", "*"): "session",  # a person's own pending changes (1.8.6.5)
    ("host-groups",): "domain:read", ("sudo",): "domain:read",
    ("federation",): "federation:read",
    ("vault",): "vault:status", ("vault", "slots"): "vault:status", ("vault", "devices"): "vault:status",
    ("security",): "security:raise",
    ("themes",): "session", ("themes", "shown"): "session",       # a person's own and the site's (1.8.6.16)
    ("settings",): "settings:admin", ("settings", "export"): "settings:admin",   # the setup wizard (1.8.5.6)
}
POST = {
    ("kept", "refresh"): "session",     # a page's Refresh: fabric-agent checks the read's own permission (1.8.9.4)
    ("events",): "session", ("jobs", "doctor"): "status:read", ("jobs", "images"): "images:update",
    ("security", "raise"): "security:raise", ("security", "kerberos"): "security:raise",
    ("settings", "plan"): "settings:admin", ("settings", "apply"): "settings:admin",
    ("settings", "dismiss"): "settings:admin",
    ("sizing", "dismiss"): "status:read",
    # a person's own theme; the site's needs theme:site, which fabric-agent checks (1.8.6.16)
    ("themes", "draft"): "session", ("themes", "save"): "session",
    ("zones",): "dns:write", ("zones", "*", "delete"): "dns:write",
    ("zones", "*", "records"): "dns:write", ("zones", "*", "records", "delete"): "dns:write",
    ("zones", "*", "records", "link"): "dns:write", ("zones", "*", "records", "update"): "dns:write",
    ("zones", "*", "networks"): "dns:write", ("zones", "*", "splits"): "dns:write",
    ("zones", "*", "splits", "update"): "dns:write", ("zones", "*", "splits", "delete"): "dns:write",
    ("zone-links",): "dns:write", ("zone-links", "*", "delete"): "dns:write",
    ("apply",): "dns:write",
    ("dns-filter", "querylog"): "dns:querylog",        # who looked up what: the admin bundle only (2.1.12.4)
    # read the resolver's log now: whoever may see the tab; fabric-agent checks which (1.12.3.18)
    ("dns-filter", "collect"): "session",
    ("dns-filter", "lists"): "dns:filter", ("dns-filter", "lists", "set"): "dns:filter",
    ("dns-filter", "lists", "delete"): "dns:filter",
    ("dns-filter", "lists", "ticks"): "dns:filter",     # the lists form's Apply, every tick at once (1.12.3.17)
    ("dns-filter", "rules"): "dns:filter", ("dns-filter", "rules", "delete"): "dns:filter",
    ("dns-filter", "upstreams"): "dns:filter", ("dns-filter", "fetch"): "dns:filter",
    ("dns-filter", "groups"): "dns:filter", ("dns-filter", "groups", "delete"): "dns:filter",
    ("dns-filter", "safe-search"): "dns:filter",
    ("pki", "describe-csr"): "pki:read", ("pki", "inspect"): "pki:read",
    ("pki", "sign"): "pki:sign", ("pki", "revoke"): "pki:revoke",
    ("pki", "lookup"): "pki:read",                     # the certificate a revocation names, before its confirmation
    ("pki", "lifetimes"): "pki:settings",              # held for PKI's Apply (2.1.5.14)
    ("pki", "issue"): "pki:issue", ("pki", "convert"): "pki:issue",
    ("tsig",): "tsig:manage", ("tsig", "*", "rotate"): "tsig:manage", ("tsig", "*", "delete"): "tsig:manage",
    ("tsig", "*", "update"): "tsig:manage",       # Edit names, held for DNS' Apply (2.1.4.13)
    ("vault", "rotate"): "vault:unlock", ("vault", "slots", "add-usb"): "vault:unlock",
    ("vault", "slots", "add-security-key"): "vault:unlock", ("vault", "slots", "add-hsm"): "vault:unlock",
    ("vault", "slots", "*", "test"): "vault:unlock", ("vault", "slots", "*", "remove"): "vault:unlock",
    ("devices",): "devices:enroll", ("devices", "*"): "devices:admin", ("devices", "*", "delete"): "devices:admin",
    ("devices", "*", "certs"): "pki:link-device",
    ("roles",): "roles:admin", ("roles", "*"): "roles:admin", ("roles", "*", "delete"): "roles:admin",
    ("people",): "people:create", ("people", "*", "reset"): "people:reset",
    ("people", "*", "disable"): "people:disable", ("people", "*", "enable"): "people:disable",
    ("people", "*", "delete"): "people:remove", ("people", "*", "groups"): "people:groups",
    ("people", "*", "edit"): "people:edit", ("people", "*", "unlock"): "people:reset",
    ("people", "*", "move"): "people:edit",                           # Move to... (1.8.8.5), with ous:admin
    ("groups",): "groups:admin", ("groups", "*", "delete"): "groups:admin",
    ("groups", "*", "managers"): "groups:admin", ("groups", "*", "move"): "groups:admin",   # Move to... (1.8.8.5)
    ("groups", "*", "members"): "session",            # a group's managers need no permission: fabric-agent checks
    ("ous",): "ous:admin", ("ous", "rename"): "ous:admin", ("ous", "delete"): "ous:admin",
    ("account", "password"): "session",               # a person's own password (1.8.6.6): theirs alone
    ("account", "groups", "*", "members"): "session",  # a group they manage, from My account: the DC decides
    # Apply per page (1.8.6.5): a person's own changes; holding one checks the change's own permission, and so
    # does its Apply, change by change
    ("pending", "hold"): "session", ("pending", "*", "drop"): "session", ("pending", "*", "discard"): "session",
    ("pending", "*", "apply"): "session",
    # Proxied apps (1.8.10.12): held for the page's Apply; a custom section takes Domain Admins, checked by fabric-agent
    ("apps",): "proxy:write", ("apps", "*"): "proxy:write", ("apps", "*", "delete"): "proxy:write",
    ("backup", "now"): "session", ("backup", "schedule"): "session",   # Domain Admins, checked by fabric-agent
    ("backup", "restore"): "session", ("backup", "reinstall"): "session",   # (1.3.7.12)
    ("backup", "upload"): "session",
    ("local-admin", "checkout"): "session",           # the DC host's local-admin: fabric-agent asks the DC the
    ("local-admin", "ssh"): "session",                # caller's tier, the Enterprise Admin's alone (2.1.7.18)
    ("machines",): "machines:admin", ("machines", "*", "enable"): "machines:admin",
    ("machines", "*", "disable"): "machines:admin", ("machines", "*", "delete"): "machines:admin",
    ("machines", "*", "move"): "machines:admin", ("machines", "*", "type"): "machines:admin",
    ("machines", "*", "sites"): "machines:admin", ("machines", "*", "keytab"): "machines:admin",
    ("domain", "password-policy"): "domain:admin", ("domain", "kerberos", "policy"): "domain:admin",
    ("domain", "signin-suffix"): "domain:admin",      # the sign-in suffixes (1.6.3.21)
    ("domain", "grants"): "groups:admin", ("domain", "grants", "sync"): "groups:admin",
    ("domain", "grants", "*"): "groups:admin", ("domain", "grants", "*", "delete"): "groups:admin",
    ("gpo", "search"): "domain:read", ("gpo", "set"): "gpo:admin", ("gpo", "clear"): "gpo:admin",
    ("host-groups",): "machines:admin", ("host-groups", "*", "delete"): "machines:admin",
    ("host-groups", "*", "members"): "machines:admin",
    ("sudo",): "sudo:admin", ("sudo", "*", "delete"): "sudo:admin",
    ("dhcp", "on"): "dhcp:write", ("dhcp", "off"): "dhcp:write",
    ("dhcp", "reservations"): "dhcp:write", ("dhcp", "reservations", "*", "delete"): "dhcp:write",
    ("dhcp", "subnets"): "dhcp:write", ("dhcp", "subnets", "update"): "dhcp:write",
    ("dhcp", "subnets", "delete"): "dhcp:write", ("dhcp", "options"): "dhcp:write",
    ("dhcp", "options", "delete"): "dhcp:write", ("dhcp", "classes"): "dhcp:write",
    ("dhcp", "classes", "*", "delete"): "dhcp:write",
    # the address manager (manual 1.10.4.35): dhcp:write here, and the grant's networks right at the site,
    # checked by fabric-agent in each function (1.10.4.34)
    ("networks", "*", "block"): "dhcp:write", ("networks", "*", "vlans"): "dhcp:write",
    ("networks", "*", "access", "*"): "dhcp:write",
    ("networks", "*", "vlans", "*"): "dhcp:write", ("networks", "*", "vlans", "*", "delete"): "dhcp:write",
    ("networks", "*", "subnets"): "dhcp:write", ("networks", "*", "subnets", "*"): "dhcp:write",
    ("networks", "*", "subnets", "*", "delete"): "dhcp:write", ("networks", "*", "ranges"): "dhcp:write",
    ("networks", "*", "ranges", "delete"): "dhcp:write", ("networks", "*", "addresses"): "dhcp:write",
    ("networks", "*", "addresses", "*"): "dhcp:write", ("networks", "*", "addresses", "*", "delete"): "dhcp:write",
    # a scan sends packets onto a site's networks and offers to record what it finds (2.1.10.26, 2.1.10.38)
    ("ipam", "scan"): "dhcp:write", ("ipam", "scan", "record"): "dhcp:write",
    ("ipam", "scan", "request"): "dhcp:write",
    ("ipam", "sync"): "dhcp:write",            # Sync now (2.1.10.29): the poll at once, never an apply
    ("ipam", "options"): "dhcp:write", ("ipam", "classes"): "dhcp:write", ("ipam", "option-defs"): "dhcp:write",
    ("ipam", "netboot"): "dhcp:write",
    ("radius", "clients"): "radius:admin", ("radius", "clients", "*", "rotate"): "radius:admin",
    ("radius", "clients", "*", "delete"): "radius:admin",
    ("radius", "people"): "radius:admin", ("radius", "people", "*", "delete"): "radius:admin",
}


def required_permission(method, route):
    """Purpose: The permission an agent request needs; routes not in the table are refused (default deny).
    Inputs:  method — "GET" or "POST" (anything else allows nothing); route — the path after /v1/ as a list
             or tuple of segments.
    Returns: a permission name (e.g. "dns:write"), "session" (any signed-in fabric user), or None (route
             not allowed).
    Fails:   never — an unknown route gives None.
    Feeds:   agent/handler.py Handler.authorize (None -> 403 "not allowed").
    Notes:   an exact entry wins; otherwise the first same-length pattern in table order where "*" matches
             any one segment.
    """
    table = GET if method == "GET" else POST if method == "POST" else {}
    route = tuple(route)
    if route in table:
        return table[route]
    for pattern, perm in table.items():
        if len(pattern) == len(route) and all(p == "*" or p == r for p, r in zip(pattern, route)):
            return perm
    return None
