"""Linked zones (manual 1.4.1.14, decision 2.1.4.19) against real servers: the part of the zones suite (run.py) that links
zones to two more BIND servers, on a container network of their own as another fabric's would be on the LAN. Through
fabric-agent's routes, the menu and `fabricctl zone-link`, then DNS' Apply, with every answer asked of the running
servers.

Called by run.py with its harness; not a suite of its own (the containers' names are the product's: one run at a time).
"""
import json
import os
import re
import sys

ZONE, REV = "lab.lan.test", "9.9.10.in-addr.arpa"

# one linked server: the zone, a zone under it, its reverse zone, and a name only this server has (SRV)
NAMED = """options { directory "/tmp"; recursion no; allow-query { any; }; listen-on { any; }; listen-on port 5353 { any; };
  listen-on-v6 { none; }; pid-file "/tmp/named.pid"; session-keyfile "/tmp/session.key"; dnssec-validation no; };
controls { };
%s"""
SOA = "$TTL 300\n@ IN SOA ns admin 1 3600 900 604800 30\n@ NS ns\n"
DATA = {ZONE: SOA + "ns A %(ip)s\nwww A 10.9.9.1\nwho TXT \"%(name)s\"\nlate A 10.9.9.3\n",
        f"deep.{ZONE}": SOA + "ns A %(ip)s\nbox A 10.9.9.2\n",
        "odd.test": SOA + "ns A %(ip)s\nwww A 10.9.9.5\n",
        REV: f"$TTL 300\n@ IN SOA ns.{ZONE}. admin.{ZONE}. 1 3600 900 604800 30\n@ NS ns.{ZONE}.\n1 PTR www.{ZONE}.\n"}


def servers(h):
    """Three servers on their own network: two that hold the zones, one that refuses every question."""
    base = f"{h.testrun.PREFIX}.48"
    net = h.testrun.name("links_test_net")
    h.testrun.create_network(net, f"{base}.0/24", f"{base}.1")
    ips = {"linked-a": f"{base}.10", "linked-b": f"{base}.11", "linked-shut": f"{base}.12"}
    for name, ip in ips.items():
        d = f"{h.W}/{name}"
        os.makedirs(d)
        zones = "".join(f'zone "{z}" {{ type primary; file "/etc/bind/{z}.db"; }};\n' for z in DATA)
        conf = NAMED % zones
        with open(f"{d}/named.conf", "w") as f:
            f.write(conf.replace("allow-query { any; }", "allow-query { none; }") if name == "linked-shut" else conf)
        for z, text in DATA.items():
            with open(f"{d}/{z}.db", "w") as f:
                f.write(text.replace("%(ip)s", ip).replace("%(name)s", name))
        h.sh(["docker", "run", "-d", "--name", h.testrun.name(name), *h.testrun.labels(), "--network", net, "--ip", ip,
              "-v", f"{d}:/etc/bind:ro", "--entrypoint", "/usr/sbin/named", h.IMAGE, "-g", "-c", "/etc/bind/named.conf"])
    h.sh(["docker", "network", "connect", net, "bind9-resolver"])        # the resolver reaches them, as over the LAN
    return net, ips


def client_network(h):
    """A LAN of clients the resolver is on too: the host asks from its own address there."""
    base = f"{h.testrun.PREFIX}.49"
    net = h.testrun.name("linkcli_test_net")
    h.testrun.create_network(net, f"{base}.0/24", f"{base}.1")
    h.sh(["docker", "network", "connect", "--ip", f"{base}.33", net, "bind9-resolver"])
    return net, f"{base}.0/24", f"{base}.1", f"{base}.33"


def clean(h):
    h.testrun.remove("container", *(h.testrun.name(n) for n in ("linked-a", "linked-b", "linked-shut")))


def link_checks(h):
    """Every check of the linked zones; h — run.py's harness (its functions and paths)."""
    check, agent, lib, short, status, dig, until = (h.check, h.agent, h.lib, h.short, h.status, h.dig, h.until)
    BIND, RES = h.BIND_IP, h.RES_IP
    net, ip = servers(h)
    cli_net, cli_cidr, client, res_there = client_network(h)
    a, b, shut = ip["linked-a"], ip["linked-b"], ip["linked-shut"]

    def vars_now():
        return json.loads(lib("import json; from fabriclib.common.load_vars import load_vars; "
                              "print(json.dumps(load_vars()))").stdout)

    def audit():
        with open(f"{h.W}/fabric/archive/audit.log") as f:
            return f.read()

    def apply_now():
        r = lib("from fabriclib.dns.apply_dns import apply_dns\nprint('DONE', apply_dns('tester', source='cli'))")
        return "DONE" in r.stdout, r.stdout[-700:] + r.stderr[-700:]

    def db():
        with open(f"{h.W}/bind9/data/db.lan.test") as f:
            return re.sub(r"\d{10}", "SERIAL", f.read())

    def conf():
        with open(f"{h.W}/resolver/config/named.conf") as f:
            return f.read()

    def menu(answers):
        return lib("from fabriclib.common.load_vars import load_vars\nfrom fabriclib.menu.edit_dns import edit_dns\n"
                   "edit_dns(load_vars())", stdin=answers)

    def command(*argv):
        r = h.sh([sys.executable, f"{h.LIB}/fabriclib/cli.py", "zone-link", *argv], ok=False)      # as fabricctl
        return r.returncode, r.stdout, r.stderr

    check("linked servers up: each answers for its own zone asked directly",
          until(lambda: short(a, f"www.{ZONE}") == short(b, f"www.{ZONE}") == "10.9.9.1")
          and until(lambda: status(shut, ZONE) == "REFUSED"), dig(a, f"www.{ZONE}"))
    ok, said = apply_now()
    plain_db, plain_conf = db(), conf()
    check("before: DNS' Apply passes; the name does not exist, and the resolver keeps that answer",
          ok and status(RES, f"www.{ZONE}", "A") == "NXDOMAIN", said)

    # ---- refusals: the reason, and the settings unchanged
    h.edit_vars(lambda v: v["dns"]["dynamic_zone_var"]["A"].append({"name": "pc.hidden", "ip": "10.9.8.60"}))
    before = vars_now()
    host = lib("from fabriclib.system.host_networks import host_networks\n"
               "print([str(i.ip) for n in host_networks().values() for i in n if not i.ip.is_loopback][0])").stdout.strip()
    own_rev = "45." + ".".join(reversed(h.testrun.PREFIX.split("."))) + ".in-addr.arpa"
    for zone, addresses, port, word in (
            ("lab", a, "", "two labels"), ("bad_name.lan", a, "", "two labels"), ("arpa.arpa", a, "", "reverse zone"),
            ("lan.test", a, "", "own domain"), ("test.", a, "", "two labels"), ("dhcp.lan.test", a, "", "DHCP registers"),
            ("x.dhcp.lan.test", a, "", "under dhcp.lan.test"), ("corp.test", a, "", "Windows domain"),
            (own_rev, a, "", "reverse zone this fabric generates"),
            ("hidden.lan.test", a, "", "pc.hidden.lan.test (A)"), ("pub.example.net", a, "", "Hide the public name"),
            (ZONE, "", "", "give the address"), (ZONE, f"{a} {b} {shut}", "", "or two"), (ZONE, f"{a},{a}", "", "twice"),
            (ZONE, "fd00::1", "", "not an IPv4"), (ZONE, "ns.lab", "", "not an IPv4"), (ZONE, "127.0.0.1", "", "loopback"),
            (ZONE, "224.0.0.1", "", "multicast"), (ZONE, "192.168.77.53", "", "this host's own"),
            (ZONE, host, "", "this host's own"), (ZONE, BIND, "", "container network"),
            (ZONE, a, "0", "between 1 and 65535"), (ZONE, a, "65536", "between 1 and 65535"), (ZONE, a, "dns", "between 1")):
        st, res = agent("/v1/zone-links", {"zone": zone, "addresses": addresses, "port": port})
        # covers: agent:post.zone-links -
        check(f"link refused: {zone} at {addresses or 'no address'} port {port or 53} ({word}), nothing saved",
              st == 400 and word in res.get("error", "") and vars_now() == before, (st, res))
    st, res = agent("/v1/zone-links", {"zone": ZONE, "addresses": ["x"]})
    check("link refused: addresses that are not text", st == 400 and "must be text" in res["error"], (st, res))
    h.edit_vars(lambda v: v.__setitem__("dns_filter", "none"))
    st, res = agent("/v1/zone-links", {"zone": ZONE, "addresses": a})
    check("link refused with the DNS filter off, saying why", st == 400 and "needs the DNS filter on" in res["error"],
          (st, res))
    h.edit_vars(lambda v: (v.__setitem__("dns_filter", "bind"), v["dns"]["dynamic_zone_var"]["A"].pop()))

    # ---- a link added, live with DNS' Apply
    st, res = agent("/v1/zone-links", {"zone": "Lab.LAN.test.", "addresses": f"{a}, {b}", "port": ""})
    # covers: agent:post.zone-links +
    check("link added: normalised, both servers hold the zone (no warning), saved and audited",
          st == 200 and res == {"zone": ZONE, "addresses": [a, b], "port": 53}
          and vars_now()["linked_zones"] == [res] and "DNS_LINK_ADD" in audit() and f"zone={ZONE}" in audit(), (st, res))
    check("not live before the Apply: the resolver still says there is no such name",
          status(RES, f"www.{ZONE}", "A") == "NXDOMAIN")
    ok, said = apply_now()
    check("DNS' Apply: a name asked before the link resolves after it (the resolver forgot its NXDOMAIN)",
          ok and "'flush_error': None" in said and short(RES, f"www.{ZONE}") == "10.9.9.1",
          (said, dig(RES, f"www.{ZONE}")))
    check("a name in a zone under the linked one resolves too", short(RES, f"box.deep.{ZONE}") == "10.9.9.2")
    ref = dig(BIND, f"www.{ZONE}", "+norecurse")
    check("BIND asked directly gives the referral, with the glue of both servers",
          re.search(rf"^{ZONE}\.\s+\d+\s+IN\s+NS\s+ns\.{ZONE}\.", ref, re.M)
          and all(re.search(rf"^ns\.{ZONE}\.\s+\d+\s+IN\s+A\s+{re.escape(x)}$", ref, re.M) for x in (a, b)), ref)
    check("the site's own names still answer, through the resolver and BIND",
          short(RES, "ns.lan.test") == short(BIND, "ns.lan.test") == "192.168.77.53")
    rpz = open(f"{h.W}/resolver/config/fabric.rpz").read()
    check("the resolver: the link forwarded in every view, not validated and never filtered",
          conf().count(f'zone "{ZONE}" {{ type forward; forward only; forwarders {{ {a} port 53; {b} port 53; }}; }};')
          == conf().count('view "') and f'"{ZONE}";' in conf().split("validate-except {", 1)[-1].split("}", 1)[0]
          and ZONE in rpz, conf()[-1500:])

    # ---- its reverse zone; a record of fabric's own there
    st, res = agent("/v1/zone-links", {"zone": REV, "addresses": a})
    h.edit_vars(lambda v: v["dns"]["dynamic_zone_var"]["A"].append({"name": "ours", "ip": "10.9.9.77"}))
    ok, said = apply_now()
    check("a reverse zone linked: an address resolves to the linked server's name", st == 200 and ok
          and short(RES, f"1.{REV}", "PTR") == f"www.{ZONE}.", (st, res, said, dig(RES, f"1.{REV}", "PTR")))
    check("a record of fabric's own with an address there: published, and no reverse zone of fabric's for it",
          short(RES, "ours.lan.test") == "10.9.9.77" and status(BIND, REV) == "REFUSED", dig(BIND, REV, "SOA"))
    rec = json.loads(lib("import json\nfrom fabriclib.dns.zone_detail import zone_detail\n"
                         "print(json.dumps([r for r in zone_detail('dynamic_zone_var')['records'] "
                         "if r['name'] == 'ours']))").stdout or "[]")
    check("...and its row says its PTR is the linked server's",
          rec and not rec[0]["ptr"] and REV in rec[0]["ptr_note"] and "linked server" in rec[0]["ptr_note"], rec)

    # ---- from a network with answers of its own and from a client group (other views)
    def ask_there(*names):
        return {n: h.sh(["dig", "+time=3", "+tries=1", "+short", "-b", client, f"@{res_there}", n, t],
                        ok=False).stdout.strip() for n, t in names}
    linked = ((f"www.{ZONE}", "A"), (f"box.deep.{ZONE}", "A"), (f"1.{REV}", "PTR"))
    want = {f"www.{ZONE}": "10.9.9.1", f"box.deep.{ZONE}": "10.9.9.2", f"1.{REV}": f"www.{ZONE}."}

    def split(v):
        v["lan_cidr"] = cli_cidr
        v["dns"]["dynamic_zone_var"]["splits"] = [{"subnets": [cli_cidr], "A": [{"name": "www", "ip": "10.9.8.99"}]}]
    h.edit_vars(split)
    r = h.deploy_resolver()
    got = ask_there(("www.lan.test", "A"), *linked)
    check("from a network with answers of its own: its own answer for the site's name, and the linked zone, the zone "
          "under it and its reverse zone resolve", got == {"www.lan.test": "10.9.8.99", **want},
          (got, r.stdout[-300:] + r.stderr[-600:]))

    def group(v):
        v["dns"]["dynamic_zone_var"].pop("splits")
        v["dns_filter_groups"] = [{"name": "kids", "clients": [client], "safe_search": False, "youtube": "strict",
                                   "allow": [], "block": []}]
    h.edit_vars(group)
    r = h.deploy_resolver()
    got = ask_there(*linked)
    check("from a client group's view too", got == want and "client group kids" in conf(),
          (got, r.stdout[-300:] + r.stderr[-600:]))

    def back(v):
        v["lan_cidr"] = "192.168.77.0/24"
        v["dns_filter_groups"] = []
    h.edit_vars(back)
    h.deploy_resolver()

    # ---- the first server down; what doctor says of one down, one refusing, and one that does not hold the zone
    h.sh(["docker", "stop", "-t", "1", h.testrun.name("linked-a")])
    check("the first server down: the second answers", until(lambda: short(RES, f"late.{ZONE}") == "10.9.9.3", 15)
          and short(RES, f"who.{ZONE}", "TXT") == '"linked-b"', dig(RES, f"late.{ZONE}"))
    st, res = agent("/v1/zone-links", {"zone": ZONE, "addresses": f"{a} {shut}", "port": "53", "edit": "on"})
    check("a link's servers changed: saved and audited; the one down and the one refusing are a warning, not a refusal",
          st == 200 and vars_now()["linked_zones"][0] == {"zone": ZONE, "addresses": [a, shut], "port": 53}
          and "no answer from " + a in res.get("warning", "") and f"{shut} refuses this host's questions" in res["warning"]
          and "security.firewall_allow" in res["warning"] and "DNS_LINK_EDIT" in audit(), (st, res))
    r = lib("from fabriclib.common.load_vars import load_vars\nfrom fabriclib.dns.links.link_warnings import link_warnings"
            "\nfrom fabriclib.dns.links.linked_zones import linked_zones\n"
            "print('\\n'.join(link_warnings(linked_zones(load_vars()))))")
    check("doctor's check names each server that does not answer for its zone, with what to do",
          f"{ZONE}: no answer from {a}" in r.stdout and f"{ZONE}: {shut} refuses" in r.stdout
          and "its LAN" in r.stdout, r.stdout + r.stderr[-300:])
    h.sh(["docker", "start", h.testrun.name("linked-a")])
    until(lambda: short(a, f"www.{ZONE}") == "10.9.9.1")
    r = lib("from fabriclib.dns.links.link_warnings import link_warnings\n"
            f"print(link_warnings([{{'zone': 'nothere.test', 'addresses': [{BIND!r}], 'port': 53}},"
            f" {{'zone': {ZONE!r}, 'addresses': [{a!r}], 'port': 53}}]))")
    check("a server that holds no such zone is said; one that holds its zone is not",
          "nothere.test" in r.stdout and ZONE not in r.stdout, r.stdout + r.stderr[-300:])
    before = vars_now()
    for body, word in (({"zone": "ghost.lan.test", "addresses": a, "edit": "on"}, "not a linked zone"),
                       ({"zone": ZONE, "addresses": f"{a} {shut}", "edit": "on"}, "nothing to change"),
                       ({"zone": ZONE, "addresses": BIND, "edit": "on"}, "container network"),
                       ({"zone": ZONE, "addresses": a}, "already linked"),
                       ({"zone": f"x.{ZONE}", "addresses": a}, f"under {ZONE}"),
                       ({"zone": "9.10.in-addr.arpa", "addresses": a}, f"above {REV}")):
        st, res = agent("/v1/zone-links", body)
        # covers: agent:post.zone-links -
        check(f"refused: {body['zone']} ({word}), nothing saved",
              st == 400 and word in res.get("error", "") and vars_now() == before, (st, res))

    # ---- the other way round: what would collide with a link is refused, naming it
    nets = "from fabriclib.dns.split.set_zone_networks import set_zone_networks\n"
    for what, (st, res) in (("a zone at the link", agent("/v1/zones", {"name": ZONE})),
                            ("a zone under it", agent("/v1/zones", {"name": f"deep.{ZONE}"})),
                            ("a record under it", agent("/v1/zones/dynamic_zone_var/records",
                                                        {"type": "A", "name": "www.lab", "ip": "10.9.8.61"}))):
        check(f"{what} is refused, naming the link, nothing saved",
              st == 400 and f"linked zone {ZONE}" in res.get("error", "") and vars_now() == before, (st, res))
    st, _ = agent("/v1/zones", {"name": "up.test"})
    st2, res = agent("/v1/zone-links", {"zone": "lab.up.test", "addresses": a})
    r = lib(nets + "try:\n    set_zone_networks('t', 'up.test', '192.168.77.0/24')\nexcept Exception as e:\n    print(e)")
    check("a zone above a link cannot answer some networks only, naming the link",
          st == st2 == 200 and "above the linked zone lab.up.test" in r.stdout, (res, r.stdout, r.stderr[-300:]))
    st, res = agent("/v1/zone-links/lab.up.test/delete", {})
    # covers: agent:post.zone-links.*.delete +
    check("a link removed: gone from the settings, audited", st == 200 and "DNS_LINK_REMOVE" in audit()
          and all(e["zone"] != "lab.up.test" for e in vars_now()["linked_zones"]), (st, res))
    st, res = agent("/v1/zone-links/lab.up.test/delete", {})
    # covers: agent:post.zone-links.*.delete -
    check("removing a zone that is not linked: refused, named", st == 400 and "lab.up.test" in res["error"], (st, res))
    agent("/v1/zones/up.test/delete", {"confirm": "up.test"})

    # ---- a vars file written by hand: the same checks when it is applied, nothing published
    for what, entry, word in (("the Windows domain", {"zone": "corp.test", "addresses": [a]}, "Windows domain"),
                              ("an address in fabric's network", {"zone": "x.lan.test", "addresses": [RES]}, "container"),
                              ("no address", {"zone": "x.lan.test"}, "give the address")):
        h.edit_vars(lambda v, e=entry: v["linked_zones"].append(e))
        was = conf()
        ok, said = apply_now()
        check(f"a vars file linking {what}: the Apply refuses it, the resolver unchanged",
              not ok and word in said and conf() == was, said)
        h.edit_vars(lambda v: v["linked_zones"].pop())

    # ---- the command and the menu reach the same units; another port is forwarded, never delegated
    code, out, err = command("add", "odd.test", a, "--port", "5353", "--no-apply")
    # covers: cli:zone-link cli:zone-link.add +
    check("zone-link add: linked on another port", code == 0 and "odd.test: linked" in out and not err, (out, err))
    ok, said = apply_now()
    code, out, err = command("list")
    # covers: cli:zone-link.list +
    check("zone-link list: each link, its servers, what it is delegated from and who can resolve it",
          code == 0 and f"{ZONE}: {a}, {shut} (delegated from lan.test)" in out and f"odd.test: {a} port 5353" in out
          and "only clients of this fabric resolve it" in out, (out, err))
    check("the zone on another port resolves through the resolver, and no delegation names it",
          ok and short(RES, "www.odd.test") == "10.9.9.5" and "odd.test" not in db(), (said, dig(RES, "www.odd.test")))
    before = vars_now()
    for argv, word in ((("add", ZONE, a, "--no-apply"), "already linked"),
                       (("add", "pub.example.net", a, "--no-apply"), "Hide the public name"),
                       (("remove", "ghost.test", "--no-apply"), "not a linked zone")):
        code, out, err = command(*argv)
        # covers: cli:zone-link.add cli:zone-link.remove -
        check(f"zone-link {argv[0]} {argv[1]} refused ({word}): exit 1, nothing saved",
              code == 1 and word in err and vars_now() == before, (out, err))
    code, out, err = command("list", "extra")
    # covers: cli:zone-link cli:zone-link.list -
    check("zone-link list with an argument it does not take: exit 2", code == 2 and "unrecognized" in err, err)
    code, out, err = command("add", "pub.example.net", b, "--hide-public", "--no-apply")
    check("zone-link add --hide-public: a public name linked on purpose", code == 0, (out, err))
    code, out, err = command("remove", "pub.example.net", "--no-apply")
    # covers: cli:zone-link.remove +
    check("zone-link remove: no longer linked", code == 0 and "no longer linked" in out
          and len(vars_now()["linked_zones"]) == 3, (out, err))

    before = vars_now()
    r = menu("l\nr\n9\na\nmenu.example.net\n" + f"{a}\n\nn\nb\nb\n")
    # covers: ask:menu.zone_links.pick ask:menu.zone_links.hide_public -
    check("menu: a number that is no link and a public name not hidden are refused, saying why",
          "Pick one of the linked zones" in r.stdout and "Hide the public name" in r.stdout and vars_now() == before,
          r.stdout[-700:] + r.stderr[-300:])
    r = menu(f"l\na\ncorp.test\n{a}\n\na\nm.lan.test\n127.0.0.1\n\na\nm.lan.test\n{a}\n99999\nx\nb\nb\n")
    # covers: ask:menu.zone_links.zone ask:menu.zone_links.addresses ask:menu.zone_links.port ask:menu.zone_links.action -
    check("menu: a zone of fabric's, a loopback address and a port out of range refused, saying why",
          "Windows domain" in r.stdout and "loopback" in r.stdout and "between 1 and 65535" in r.stdout
          and vars_now() == before, r.stdout[-700:] + r.stderr[-300:])
    r = menu(f"l\na\nmenu.example.net\n{b}\n\ny\nb\nb\n")
    # covers: ask:menu.zone_links.action ask:menu.zone_links.zone ask:menu.zone_links.addresses ask:menu.zone_links.port +
    # covers: ask:menu.zone_links.hide_public +
    check("menu: a public name linked once its hiding is said yes to", "menu.example.net linked" in r.stdout
          and vars_now()["linked_zones"][-1] == {"zone": "menu.example.net", "addresses": [b], "port": 53},
          r.stdout[-500:] + r.stderr[-300:])
    r = menu(f"l\ne\n4\n{a}\n5353\nr\n4\nb\nb\n")
    # covers: ask:menu.zone_links.pick +
    check("menu: a link's server and port changed, then the link removed",
          f"menu.example.net changed: {a} port 5353" in r.stdout and "menu.example.net is no longer linked" in r.stdout
          and vars_now() == before, r.stdout[-700:] + r.stderr[-300:])

    # ---- every link removed: fabric answers again, and what it renders is what it rendered before
    for zone in (ZONE, REV, "odd.test"):
        agent(f"/v1/zone-links/{zone}/delete", {})
    h.edit_vars(lambda v: v["dns"]["dynamic_zone_var"]["A"].pop())
    ok, said = apply_now()
    check("the links removed: the linked server's names are gone (the resolver forgot them)",
          ok and status(RES, f"www.{ZONE}", "A") == "NXDOMAIN" and status(BIND, f"www.{ZONE}", "A") == "NXDOMAIN",
          (said, dig(RES, f"www.{ZONE}")))
    check("...and the zone file and the resolver's configuration are as before any link", db() == plain_db
          and conf() == plain_conf, (db()[-600:], conf()[-600:]))
    clean(h)
    h.testrun.remove("container", "bind9-resolver")          # it is on both networks
    h.testrun.remove("network", net, cli_net)
