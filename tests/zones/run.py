#!/usr/bin/env python3
"""Zones added and removed in seconds (manual 1.4.1.3, decision 2.1.4.5) with real containers: fabric's BIND image run
from the configuration fabric renders (its named.conf, keys, ACLs and zone list) and the DNS filter's resolver from
the configuration deploy_resolver writes, both reloaded by the code under test. The code runs from an installed-looking
tree (<out>/zones/fabric/lib), as on a host: fabric-agent's routes (POST /v1/zones, /v1/zones/<key>/delete) as the
console calls them, and the menu (`fabricctl`, DNS Configuration) driven on its standard input. TSIG keys made
by mode, their names edited and records granted with their aliases (2.1.4.12 to 2.1.4.14), checked with nsupdate
against the same BIND.

    sudo python3 tests/zones/run.py          (needs Docker and dig)
"""
import ast
import http.client
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import types

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "tests", "common"))
import test_run as testrun  # noqa: E402
W = os.environ.get("FABRIC_TEST_OUT", "/tmp/fabric-tests") + "/zones"
LIB = f"{W}/fabric/lib"
NET, SUBNET, GATEWAY = testrun.name("zones_test_net"), f"{testrun.PREFIX}.44.0/24", f"{testrun.PREFIX}.44.1"
BIND_IP, RES_IP = f"{testrun.PREFIX}.44.30", f"{testrun.PREFIX}.44.33"
IMAGE = "fabric/bind9:" + testrun.name("zonetest")
# bind9 and bind9-resolver are the product's names (fabric's rndc and reloads use them): one such run at a time
# (manual 3.1.2.6), and only this run's are removed
LOCK = testrun.product_names_lock("zones").__enter__()
SOCK = f"{W}/agent.sock"
FAILED = 0
sys.path[0:0] = [os.path.join(REPO, "src")]


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {str(detail)[:600]}"))


def sh(cmd, ok=True, **kw):
    res = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, **kw)
    if ok and res.returncode != 0:
        raise SystemExit(f"command failed: {cmd}\n{res.stdout}\n{res.stderr}")
    return res


def dig(server, *args):
    return sh(["dig", "+time=3", "+tries=1", f"@{server}", *args], ok=False).stdout


def short(server, name, rtype="A"):
    return sh(["dig", "+time=3", "+tries=1", "+short", f"@{server}", name, rtype], ok=False).stdout.strip()


def status(server, name, rtype="SOA"):
    out = dig(server, name, rtype)
    return out.split("status: ", 1)[1].split(",", 1)[0] if "status: " in out else "no answer"


def until(fn, seconds=30):
    end = time.time() + seconds
    while time.time() < end:
        if fn():
            return True
        time.sleep(0.5)
    return False


def lib(code, stdin=None):
    """Run Python in the installed tree (its paths: <W>/fabric/config/vars.yaml, ...)."""
    return sh([sys.executable, "-c", f"import sys; sys.path.insert(0, {LIB!r})\n{code}"], ok=False, input=stdin,
              env={**os.environ, "TERM": "dumb"})


class UConn(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(300)
        self.sock.connect(SOCK)


def agent(path, body):
    """POST to fabric-agent as a root peer (the host: no token, the actor from the body)."""
    c = UConn("x")
    c.request("POST", path, body=json.dumps({"actor": "tester", **body}), headers={"Content-Type": "application/json"})
    r = c.getresponse()
    return r.status, json.loads(r.read().decode() or "null")


def vars_dns():
    return json.loads(lib("import json; from fabriclib.common.load_vars import load_vars; "
                          "print(json.dumps(load_vars().get('dns')))").stdout)


# ---- what needs no host: the routes' permissions, the resolver's forward list
from fabriclib.dns_filter.common.filter_zones import filter_zones  # noqa: E402
from fabriclib.rbac.permissions import BUNDLES  # noqa: E402
from fabriclib.rbac.required_permission import required_permission  # noqa: E402

check("permissions: adding and removing a zone need dns:write",
      required_permission("POST", ["zones"]) == "dns:write"
      and required_permission("POST", ["zones", "home.lan", "delete"]) == "dns:write")
check("permissions: the auditor may read zones but not change them",
      "dns:read" in BUNDLES["fabric-auditor"] and "dns:write" not in BUNDLES["fabric-auditor"])
fz = filter_zones({"domain": "lan.test", "dns": {"dynamic_zone_var": {}, "home.lan": {"zone_authority": True}}},
                  {"children": [], "upstream": None})
check("the resolver forwards every zone in dns: to BIND, the site's domain first", fz[0] == "lan.test"
      and "home.lan" in fz and "dynamic_zone_var" not in fz, fz)

# ---- the installed tree, its settings and secrets
SECRETS = {"ca_password": "x", "rndc_secret": "dGVzdC1vbmx5LXJuZGMtc2VjcmV0LTMyLWJ5dGVzISE=",
           "resolver_rndc_secret": "c2VjcmV0LXRlc3Qta2V5LWZvci1mYWJyaWMtcmVzb2x2ZXI=",
           "keycloak_admin_user": "admin", "keycloak_admin_password": "x", "keycloak_db_password": "x",
           "webui_oidc_secret": "x", "tsig_secrets": {}}
VARS = {"deploy_base_dir": W, "domain": "lan.test", "org_domain": "lan.test", "hostname": "pi-core",
        "host_ip": "192.168.77.53", "lan_cidr": "192.168.77.0/24", "fabric_subnet": SUBNET,
        "ip_bind9": BIND_IP, "ip_resolver": RES_IP, "host_ram_capacity": 8, "ad_domain": "corp.test",
        "dns_filter": "bind", "dns_filter_lists": [], "dns_filter_upstreams": [{"address": "1.1.1.1", "name": "cloudflare-dns.com"}],
        "service_users": {"bind": {"uid": 600, "gid": 600}, "resolver": {"uid": 913, "gid": 913}},
        "dns": {"dynamic_zone_var": {"zone_authority": True, "A": [{"name": "www", "ip": "10.9.8.7"}]}},
        # the zone path checks the settings as an apply does (2.1.4.7, 2.1.10.21): an install's password policy (2.1.6.13)
        "ad_password_policy": {"minimum_length": 14, "complexity": True, "history": 24, "minimum_age_days": 0,
                               "maximum_age_days": 0, "lockout_threshold": 5, "lockout_minutes": 15,
                               "lockout_window_minutes": 15}}
# every container address inside the test's network, as an install that moves fabric_subnet sets them: the zone path
# runs the apply's check, which refuses one outside it (check_service_settings)
with open(f"{REPO}/templates/vars.yaml.j2") as f:
    for key, last in re.findall(r"^(ip_\w+): \{\{ ip_\w+ \| default\('10\.255\.0\.(\d+)'\) \}\}", f.read(), re.M):
        VARS.setdefault(key, SUBNET.rsplit('.', 1)[0] + '.' + last)
agent_proc = None
try:
    testrun.remove("container", "bind9", "bind9-resolver")
    testrun.remove("network", NET)
    shutil.rmtree(W, ignore_errors=True)
    ignore = shutil.ignore_patterns("__pycache__")
    shutil.copytree(f"{REPO}/src/fabriclib", f"{LIB}/fabriclib", ignore=ignore)
    shutil.copytree(f"{REPO}/src/agent", f"{LIB}/agent", ignore=ignore)
    shutil.copytree(f"{REPO}/templates", f"{W}/fabric/jinja", ignore=ignore)
    for src, dest in (("static/nginx/style.css", "nginx/www/shared"), ("static/vendor/marked.min.js", "nginx/www/manual"),
                      ("static/vendor/mermaid.min.js", "nginx/www/manual"), ("static/setup-site/site.css", "nginx/www/shared"),
                      ("static/setup-site/theme.css", "nginx/www/shared"), ("static/setup-site/favicon.svg", "nginx/www/shared"),
                      ("static/setup-site/site.js", "nginx/www/shared")):   # as packaging/deb/assemble-tree.sh does
        shutil.copy(f"{REPO}/{src}", f"{W}/fabric/jinja/{dest}/")
    for f in ("VERSION", "images.lock.yaml"):
        shutil.copy(f"{REPO}/config/{f}", f"{W}/fabric/{f}")
    os.makedirs(f"{W}/fabric/config")
    import yaml  # noqa: E402
    with open(f"{W}/fabric/config/vars.yaml", "w") as f:
        yaml.safe_dump(VARS, f, sort_keys=False)
    fd = os.open(f"{W}/fabric/config/fabric-secrets.yml", os.O_WRONLY | os.O_CREAT, 0o600)
    with os.fdopen(fd, "w") as f:
        yaml.safe_dump(SECRETS, f)
    for d in ("config", "data", "log", "cache", "ssl"):
        os.makedirs(f"{W}/bind9/{d}")
    os.makedirs(f"{W}/samba/bind")
    for f in ("dlz.conf", "options.conf"):           # no Windows domain: empty includes, as deploy_samba leaves them
        open(f"{W}/samba/bind/{f}", "w").close()
    sh(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2",
        "-subj", "/CN=dns.lan.test", "-keyout", f"{W}/bind9/ssl/privkey.pem", "-out", f"{W}/bind9/ssl/fullchain.pem"])
    sh(f"chown -R 600:600 {W}/bind9")

    # BIND not running: the quick path refuses, saying why (its files are rendered for the start below)
    r = lib("from fabriclib.dns.publish_zone_list import publish_zone_list\n"
            "try:\n    publish_zone_list(added=('lan.test',))\nexcept Exception as e:\n    print('REFUSED', e)")
    check("BIND not running: the reload is refused, saying why", "REFUSED" in r.stdout and "bind9" in r.stdout,
          r.stdout + r.stderr)
    check("BIND's configuration rendered as apply renders it (zone list, keys, ACLs, the site's zone file)",
          all(os.path.exists(f"{W}/bind9/config/{n}") for n in ("named.conf", "named.conf.zones", "named.conf.keys",
                                                                "named.conf.acl", "rndc.key"))
          and os.path.exists(f"{W}/bind9/data/db.lan.test")
          and oct(os.stat(f"{W}/bind9/config/named.conf.keys").st_mode & 0o777) == "0o600")

    # the containers: BIND from fabric's configuration, the resolver from deploy_resolver's
    debian = sh([sys.executable, os.path.join(REPO, "tests", "image_ref.py"), "debian"]).stdout.strip()
    sh(["docker", "build", "-q", "-t", IMAGE, "--build-arg", f"BASE_IMAGE={debian}", f"{REPO}/packaging/images/bind9"])
    testrun.create_network(NET, SUBNET, GATEWAY)
    sh(["docker", "run", "-d", "--name", "bind9", *testrun.labels(), "--network", NET, "--ip", BIND_IP, "--user", "600:600",
        "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
        "--tmpfs", "/run/named:uid=600,gid=600,mode=0755,size=4m", "--tmpfs", "/tmp:noexec,nosuid,size=8m",
        "-v", f"{W}/bind9/config:/etc/bind:ro", "-v", f"{W}/bind9/data:/var/lib/bind",
        "-v", f"{W}/bind9/log:/var/log", "-v", f"{W}/bind9/cache:/var/cache/bind",
        "-v", f"{W}/bind9/ssl:/etc/bind9/ssl:ro", "-v", f"{W}/samba/bind:/etc/bind-samba:ro", IMAGE])
    up = until(lambda: "10.9.8.7" in short(BIND_IP, "www.lan.test"))
    check("BIND starts from fabric's rendered configuration and serves the site's zone", up,
          sh("docker logs --tail 30 bind9", ok=False).stderr)
    # a zone list installed without `rndc reconfig` (an apply stopped after BIND's files, 2.3.10.11.16): found, so
    # the next apply reconfigures; a zone BIND serves is not named
    from fabriclib.dns.zones_bind_lacks import zones_bind_lacks  # noqa: E402
    lack_dir = f"{W}/lacks"
    os.makedirs(lack_dir, exist_ok=True)
    for name in ("db.lan.test", "db.not-listed.test"):
        open(os.path.join(lack_dir, name), "w").close()
    lacking = zones_bind_lacks(lack_dir)
    check("a zone with a file that the running BIND does not know is found (the next apply reconfigures BIND); "
          "one it serves is not", lacking == ["not-listed.test"], lacking)
    DEPLOY_RESOLVER = ("import json\nfrom fabriclib.common.jinja_env import jinja_env\nfrom fabriclib.common.load_vars import "
                       "load_vars\nfrom fabriclib.secrets.load_secrets import load_secrets\nfrom fabriclib.deploy.render_vars "
                       "import render_vars\nfrom fabriclib.dns_filter.deploy_resolver import deploy_resolver\n"
                       f"env = jinja_env({W + '/fabric/jinja'!r})\ns = load_secrets()\nv, _ = render_vars(env, s, load_vars())\n"
                       "deploy_resolver(v, s, {'children': [], 'upstream': None}, env)\nprint('rendered')")
    r = lib(DEPLOY_RESOLVER)
    check("the resolver's configuration rendered", "rendered" in r.stdout, r.stderr[-600:])
    sh(["docker", "run", "-d", "--name", "bind9-resolver", *testrun.labels(), "--network", NET, "--ip", RES_IP, "--user", "913:913",
        "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
        "--tmpfs", "/run/named:uid=913,gid=913,mode=0755,size=4m", "--tmpfs", "/tmp:noexec,nosuid,size=8m",
        "-v", f"{W}/resolver/config:/etc/bind:ro",
        "-v", f"{W}/resolver/tls:/etc/bind-tls:ro", "-v", f"{W}/resolver/log:/var/log/named",
        "-v", f"{W}/resolver/cache:/var/cache/bind", "--entrypoint", "/usr/sbin/named", IMAGE,
        "-f", "-c", "/etc/bind/named.conf"])
    up = until(lambda: "10.9.8.7" in short(RES_IP, "www.lan.test"))
    check("the resolver starts and forwards the site's zone to BIND", up,
          sh("docker logs --tail 30 bind9-resolver", ok=False).stderr)

    # fabric-agent from the tree, as on the host
    agent_proc = subprocess.Popen([sys.executable, f"{LIB}/agent/server.py", "--socket", SOCK, "--socket-gid", "0"],
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    until(lambda: os.path.exists(SOCK), 10)

    # ---- add a zone through the agent (the console's route)
    t0 = time.time()
    st, res = agent("/v1/zones", {"name": "Home.LAN.", "hide_public": False})
    took = time.time() - t0
    # covers: agent:post.zones +
    check("add: POST /v1/zones accepts a zone, normalised (lowercase, no trailing dot)",
          st == 200 and res["name"] == "home.lan" and res["resolver"] and not res["public"]
          and "warning" not in res, (st, res))   # the resolver forgot the new zone (2.1.4.9): no warning
    check(f"add: in seconds, not an apply ({took:.1f} s)", took < 30, took)
    check("add: saved in dns: with its ns record (zone_authority)",
          vars_dns().get("home.lan") == {"zone_authority": True}, vars_dns())
    check("add: BIND answers for the zone at once (SOA, and ns.<zone> at host_ip)",
          status(BIND_IP, "home.lan") == "NOERROR" and short(BIND_IP, "ns.home.lan") == "192.168.77.53",
          dig(BIND_IP, "ns.home.lan"))
    check("add: a record in the new zone resolves through the resolver (forwarded to BIND, never filtered)",
          until(lambda: short(RES_IP, "ns.home.lan") == "192.168.77.53", 10), dig(RES_IP, "ns.home.lan"))
    conf = open(f"{W}/resolver/config/named.conf").read()
    check("add: the resolver forwards the zone to BIND in every view, never validating it (unsigned, 2.1.12.7)",
          conf.count('zone "home.lan" { type forward;') == conf.count('view "') and '"home.lan";' in
          conf.split("validate-except {", 1)[-1].split("}", 1)[0])
    audit = open(f"{W}/fabric/archive/audit.log").read()
    check("add: audited", "DNS_ZONE_ADD" in audit and "zone=home.lan" in audit, audit[-300:])

    # ---- refused names: the reason, and nothing changed
    before = vars_dns()
    for name, why, word in (("lan.test", "the site's own domain", "site's own"),
                            ("dhcp.lan.test", "the DHCP zone", "DHCP"),
                            ("corp.test", "the Windows domain's zone", "Windows"),
                            ("7.168.192.in-addr.arpa", "a reverse zone", "reverse"),
                            ("home.lan", "an existing zone", "already"),
                            ("nodots", "a single label", "two labels"),
                            ("bad_name.lan", "not a DNS name", "two labels"),
                            ("shop.example.com", "a public name without the tick", "Hide the public name")):
        st, res = agent("/v1/zones", {"name": name})
        # covers: agent:post.zones -
        check(f"add refused: {why}, saying why, nothing changed",
              st == 400 and word in res["error"] and vars_dns() == before, (st, res))
    st, res = agent("/v1/zones", {"name": 7})
    check("add refused: a name that is not text", st == 400 and "must be text" in res["error"], (st, res))
    st, res = agent("/v1/zones", {"name": "shop.example.com", "hide_public": True})
    check("add: a public name with 'Hide the public name' ticked is served",
          st == 200 and res["public"] and status(BIND_IP, "shop.example.com") == "NOERROR", (st, res))

    # ---- the reload fails: the vars change is rolled back and the reason given
    sh("docker stop bind9-resolver")
    st, res = agent("/v1/zones", {"name": "lab.test"})
    check("add while the resolver cannot reload: refused, saying why",
          st == 400 and "not added" in res["error"] and "resolver" in res["error"], (st, res))
    check("rollback: the zone is not in the vars, BIND does not serve it, its file is gone",
          "lab.test" not in vars_dns() and status(BIND_IP, "lab.test") != "NOERROR"
          and not os.path.exists(f"{W}/bind9/data/db.lab.test"), (vars_dns(), dig(BIND_IP, "lab.test", "SOA")))
    sh("docker start bind9-resolver")
    until(lambda: "10.9.8.7" in short(RES_IP, "www.lan.test"))

    # ---- removal: refused while a TSIG key names the zone, or without the name typed again
    st, res = agent("/v1/tsig", {"name": "home-acme", "zone": "home.lan", "scope": "acme-zone"})
    check("a TSIG key for the new zone is created (the Keys page)", st == 200, (st, res))
    st, res = agent("/v1/zones/home.lan/delete", {"confirm": "home.lan"})
    check("remove refused while a TSIG key names the zone, saying which",
          st == 400 and "TSIG key home-acme" in res["error"] and "home.lan" in vars_dns(), (st, res))
    st, res = agent("/v1/zones", {"name": "keys.test"})
    check("a zone change renders the new key too (BIND's zone list names it): accepted",
          st == 200 and status(BIND_IP, "keys.test") == "NOERROR", (st, res))
    st, _ = agent("/v1/tsig/home-acme/delete", {})
    check("the key removed", st == 200)
    for key, confirm, why, word in (("home.lan", "home.la", "the name typed wrong", "type the zone's name"),
                                    ("dynamic_zone_var", "lan.test", "the site's own zone", "cannot be removed"),
                                    ("nowhere.lan", "nowhere.lan", "an unknown zone", "unknown zone")):
        st, res = agent(f"/v1/zones/{key}/delete", {"confirm": confirm})
        # covers: agent:post.zones.*.delete -
        check(f"remove refused: {why}, saying why", st == 400 and word in res["error"], (st, res))
    st, res = agent("/v1/zones/home.lan/records", {"type": "A", "name": "nas", "ip": "10.9.8.20"})
    check("a record added to the zone (published by the next apply)", st == 200, (st, res))
    st, res = agent("/v1/zones/home.lan/delete", {"confirm": "HOME.LAN"})
    # covers: agent:post.zones.*.delete +
    check("remove: accepted with the name typed again, the record count returned",
          st == 200 and res == {"key": "home.lan", "name": "home.lan", "records": 1}, (st, res))
    check("remove: BIND and the resolver stop answering for it, its zone file is gone",
          status(BIND_IP, "home.lan") != "NOERROR" and short(RES_IP, "ns.home.lan") != "192.168.77.53"
          and not os.path.exists(f"{W}/bind9/data/db.home.lan") and "home.lan" not in vars_dns()
          and 'zone "home.lan"' not in open(f"{W}/resolver/config/named.conf").read(),
          (dig(BIND_IP, "home.lan", "SOA"), dig(RES_IP, "ns.home.lan")))
    audit = open(f"{W}/fabric/archive/audit.log").read()
    check("remove: audited with the records removed", "DNS_ZONE_DELETE" in audit and "10.9.8.20" in audit,
          audit[-300:])

    # ---- the menu (sudo fabricctl, DNS Configuration) reaches the same units
    menu = "from fabriclib.common.load_vars import load_vars\nfrom fabriclib.menu.edit_dns import edit_dns\n" \
           "edit_dns(load_vars())"
    r = lib(menu, stdin="a\nmenu.lan\n\nb\n")
    check("menu: 'a' adds a zone and BIND answers for it", "Zone menu.lan added" in r.stdout
          and status(BIND_IP, "menu.lan") == "NOERROR", r.stdout[-400:] + r.stderr[-400:])
    r = lib(menu, stdin="a\nlan.test\n\nb\n")
    check("menu: 'a' refuses a name BIND already answers for, saying why", "site's own domain" in r.stdout,
          r.stdout[-400:])
    r = lib(menu, stdin="a\nshop.example.net\nn\n\nb\n")
    # covers: ask:menu.dns.hide_public -
    check("menu: a public name asks whether it hides the real one; no is refused",
          "Hide the public name?" in r.stdout and "Tick 'Hide the public name'" in r.stdout, r.stdout[-400:])
    r = lib(menu, stdin="a\nshop.example.org\ny\n\nb\n")
    # covers: ask:menu.dns.hide_public +
    check("menu: a public name with yes to hiding the real one is added and BIND answers for it",
          "Zone shop.example.org added" in r.stdout and status(BIND_IP, "shop.example.org") == "NOERROR",
          r.stdout[-400:] + r.stderr[-400:])
    idx = 1 + [k for k in vars_dns() if k != "dynamic_zone_var"].index("menu.lan") + 1
    r = lib(menu, stdin=f"r\n{idx}\nwrong.lan\n\nb\n")
    # covers: ask:menu.dns.remove_pick ask:menu.dns.remove_confirm -
    check("menu: 'r' shows the record count and refuses a name typed wrong",
          "removes its 0 record(s)" in r.stdout and "type the zone's name" in r.stdout
          and "menu.lan" in vars_dns(), r.stdout[-400:])
    r = lib(menu, stdin=f"r\n{idx}\nmenu.lan\n\nb\n")
    # covers: ask:menu.dns.remove_pick ask:menu.dns.remove_confirm +
    check("menu: 'r' removes the zone once its name is typed again", "Zone menu.lan removed" in r.stdout
          and status(BIND_IP, "menu.lan") != "NOERROR" and "menu.lan" not in vars_dns(), r.stdout[-400:])
    r = lib(menu, stdin="r\n1\n\nb\n")
    check("menu: 'r' refuses the site's own zone", "cannot be removed" in r.stdout, r.stdout[-400:])
    # fabric's own names (2.1.2.22 item 6): the host's A record comes back on every render, so its delete is refused
    # in the menu as in the console, naming the setting it follows
    st, res = agent("/v1/zones/dynamic_zone_var/records", {"type": "A", "name": "pi-core", "ip": "192.168.77.53"})
    pos = 1 + [r["name"] for r in vars_dns()["dynamic_zone_var"]["A"]].index("pi-core")
    r = lib(menu, stdin=f"1\nd\n{pos}\n\nb\nb\n")
    check("menu: deleting one of fabric's own names (the host's A) is refused, naming the setting; it stays",
          st == 200 and "provided by fabric" in r.stdout and "hostname" in r.stdout
          and "pi-core" in [x["name"] for x in vars_dns()["dynamic_zone_var"]["A"]], r.stdout[-600:])
    st, res = agent("/v1/zones/dynamic_zone_var/records/delete", {"type": "A", "index": pos - 1, "name": "pi-core"})
    check("the agent refuses it too (400), saying why", st == 400 and "provided by fabric" in str(res), (st, res))
    r = lib(menu, stdin="1\nd\n1\n\nb\nb\n")
    check("menu: an admin's own record still deletes", "www" not in [x["name"] for x in
                                                                     vars_dns()["dynamic_zone_var"].get("A", [])],
          r.stdout[-400:])
    # ---- DNS' own Apply (decision 2.1.8.24): a record saved by its route (as a held change runs at Apply), then the
    # BIND-only deploy: BIND serves it, reloaded, never restarted; only BIND's files and the landing page installed
    st, res = agent("/v1/zones/dynamic_zone_var/records", {"type": "A", "name": "applied", "ip": "10.9.8.44"})
    started = sh("docker inspect -f '{{.State.StartedAt}}' bind9", ok=False).stdout.strip()
    code = ("from fabriclib.dns.apply_dns import apply_dns\ntry:\n    print('DONE', apply_dns('tester', source='cli'))\n"
            "except Exception as e:\n    print('REFUSED', type(e).__name__, e)")
    r = lib(code)
    check("DNS' Apply: the BIND-only deploy serves the new record; BIND reloaded, not restarted",
          st == 200 and "DONE" in r.stdout and "lan.test" in r.stdout and "10.9.8.44" in short(BIND_IP, "applied.lan.test")
          and sh("docker inspect -f '{{.State.StartedAt}}' bind9", ok=False).stdout.strip() == started,
          r.stdout.strip().splitlines()[-2:] + [r.stderr[-300:]])
    check("DNS' Apply: only BIND's files and the landing page installed (no other service's folder made)",
          os.path.exists(f"{W}/nginx/www/landing/index.html") and not os.path.exists(f"{W}/keycloak")
          and not os.path.exists(f"{W}/nginx/nginx.conf"), sorted(os.listdir(W)))
    r = lib(code)
    # a zone holding DHCP's kept PTRs (2.1.10.7) is not swapped again for them: find_changed_zones compares fabric's
    # part of the deployed file only (2.3.10.11.13; 2.3.8.3.22's finding). The same after Kea's registration, below.
    again = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else ""
    check("DNS' Apply again with nothing changed: BIND's configuration not reloaded, no zone swapped, said",
          again.startswith("DONE") and "'config': False" in again and "'zones': []" in again, again)
    # ---- the landing page's certificate (2.1.8.29): DNS' Apply issues none, and says when a full apply would

    def landing_cert(names):
        """Stand in the landing page's certificate holding these names (as setup's would)."""
        d = f"{W}/nginx/certs/info.lan.test"
        os.makedirs(d, exist_ok=True)
        sh(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2",
            "-subj", f"/CN={names[0]}", "-addext", "subjectAltName=" + ",".join(f"DNS:{n}" for n in names),
            "-keyout", f"{d}/privkey.pem", "-out", f"{d}/fullchain.pem"])

    def stale_after_apply():
        out = lib(code).stdout.strip().splitlines()
        done = out[-1][len("DONE "):] if out and out[-1].startswith("DONE ") else "{}"
        return ast.literal_eval(done).get("landing_cert", "no answer"), out[-1:]

    landing_cert(["pi-core.lan.test", "old.lan.test"])
    stale, said = stale_after_apply()
    check("DNS' Apply: a landing certificate whose names are not the page's is said, the names a full apply changes",
          isinstance(stale, dict) and stale["extra"] == ["old.lan.test"] and "lan.test" in stale["missing"], said)
    exact = sorted({"pi-core.lan.test", *stale.get("missing", [])}) if isinstance(stale, dict) else ["pi-core.lan.test"]
    landing_cert(exact)
    stale, said = stale_after_apply()
    check("...a certificate holding exactly the page's names: nothing said", stale is None, said)
    shutil.rmtree(f"{W}/nginx/certs", ignore_errors=True)
    # ---- DHCP between applies (2.3.4.3, 2.3.10.4.10; decision 2.1.4.7, extended by 2.1.10.21): a zone change renders
    # BIND's zone list from the same checked settings as an apply, so DHCP's reverse zones, Kea's grants and the
    # denies on hand-set PTRs stay
    _rev = ".".join(reversed(testrun.PREFIX.split(".")))      # this run's prefix, reversed
    REV45, REV46 = f"45.{_rev}.in-addr.arpa", f"46.{_rev}.in-addr.arpa"
    iface = lib("from fabriclib.system.host_networks import host_networks\nprint(sorted(host_networks())[0])")
    iface = iface.stdout.strip()
    kea_secret = "a2VhLWRkbnMtdGVzdC1vbmx5LXNlY3JldC0zMi1ieXRlcyE="
    with open(f"{W}/fabric/config/fabric-secrets.yml") as f:
        sec = yaml.safe_load(f)
    sec["kea_ddns_secret"] = kea_secret
    with open(f"{W}/fabric/config/fabric-secrets.yml", "w") as f:
        yaml.safe_dump(sec, f)
    with open(f"{W}/kea-ddns.key", "w") as f:       # nsupdate reads the key from a file, never the command line
        f.write(f'key "kea-ddns" {{ algorithm hmac-sha256; secret "{kea_secret}"; }};\n')

    def edit_vars(fn):
        with open(f"{W}/fabric/config/vars.yaml") as f:
            v = yaml.safe_load(f)
        fn(v)
        with open(f"{W}/fabric/config/vars.yaml", "w") as f:
            yaml.safe_dump(v, f, sort_keys=False)

    def kea_on(v):
        v["install_kea"] = True                     # a pool in 45 (no name set by hand: DHCP's only), one in 46
        v["dhcp"] = {"interfaces": [iface], "subnets": [
            {"subnet": f"{testrun.PREFIX}.45.0/24", "name": "lab45", "vlan": 45, "pools": [f"{testrun.PREFIX}.45.100 - {testrun.PREFIX}.45.150"],
             "routers": f"{testrun.PREFIX}.45.1"},
            {"subnet": f"{testrun.PREFIX}.46.0/24", "name": "lab46", "vlan": 46, "pools": [f"{testrun.PREFIX}.46.100 - {testrun.PREFIX}.46.150"],
             "routers": f"{testrun.PREFIX}.46.1"}]}
        v["dns"]["dynamic_zone_var"].setdefault("A", []).append({"name": "nas46", "ip": f"{testrun.PREFIX}.46.9"})
    edit_vars(kea_on)
    # what an apply leaves: the reverse zones' files and BIND's zone list (the same shared check, check_rendered)
    r = lib("import os\nfrom fabriclib.common.jinja_env import jinja_env\nfrom fabriclib.common.load_vars import "
            "load_vars\nfrom fabriclib.common.paths import FEDERATION_FILE\nfrom fabriclib.secrets.load_secrets "
            "import load_secrets\nfrom fabriclib.deploy.render_vars import render_vars\nfrom "
            "fabriclib.deploy.check_rendered import check_rendered\nfrom fabriclib.dns.publish_zone_list import "
            f"publish_zone_list\nenv = jinja_env({W + '/fabric/jinja'!r})\ns = load_secrets()\n"
            "v, c = render_vars(env, s, load_vars())\nrev = check_rendered(v, s, c, FEDERATION_FILE)['reverse']\n"
            "c.update(v)\nfor zone, ptrs in rev['zones'].items():\n"
            f"    path = {W + '/bind9/data/db.'!r} + zone\n"
            "    open(path, 'w').write(env.get_template('bind9/data/reverse-zone.j2').render(**c, "
            "reverse_zone_name=zone, ptr_records=ptrs))\n    os.chown(path, 600, 600)\n"
            "publish_zone_list()\nprint('applied', sorted(rev['zones']))")
    check("DHCP on: the apply's zone list serves DHCP's reverse zones", "applied" in r.stdout
          and status(BIND_IP, REV45) == "NOERROR" and status(BIND_IP, REV46) == "NOERROR",
          r.stdout[-400:] + r.stderr[-600:])

    def zone_list():
        return open(f"{W}/bind9/config/named.conf.zones").read()

    def zone_block(text, zone):
        return text.split(f'zone "{zone}"', 1)[-1].split("\n};", 1)[0] if f'zone "{zone}"' in text else ""

    # covers: agent:post.zones +
    st, res = agent("/v1/zones", {"name": "between.lan"})
    conf = zone_list()
    check("add between applies: accepted, and the zone list keeps the reverse zone that holds only DHCP's PTRs, "
          "with Kea's grant", st == 200 and 'grant "kea-ddns" zonesub PTR DHCID;' in zone_block(conf, REV45)
          and status(BIND_IP, "between.lan") == "NOERROR" and status(BIND_IP, REV45) == "NOERROR", (st, res, conf))
    check("add between applies: the PTR set by hand keeps its deny before Kea's grant (2.1.10.20)",
          f'deny "kea-ddns" name 9.{REV46}. ANY;' in zone_block(conf, REV46)
          and 'grant "kea-ddns" zonesub PTR DHCID;' in zone_block(conf, REV46)
          and 'grant "kea-ddns" zonesub A AAAA DHCID;' in zone_block(conf, "dhcp.lan.test"), conf)
    upd = sh(f"printf 'server {BIND_IP}\\nzone {REV45}\\nupdate add 120.{REV45} 60 PTR laptop9.dhcp.lan.test.\\n"
             f"send\\n' | nsupdate -k {W}/kea-ddns.key 2>&1", ok=False)
    check("add between applies: DHCP's PTR registration still works (Kea's key adds a PTR in its reverse zone)",
          upd.returncode == 0 and short(BIND_IP, f"120.{REV45}", "PTR") == "laptop9.dhcp.lan.test.",
          upd.stdout[-300:])
    grab = sh(f"printf 'server {BIND_IP}\\nzone {REV46}\\nupdate delete 9.{REV46} PTR\\nupdate add 9.{REV46} 60 PTR "
              f"evil.dhcp.lan.test.\\nsend\\n' | nsupdate -k {W}/kea-ddns.key 2>&1", ok=False).stdout
    check("add between applies: Kea's key still may not replace the PTR set by hand",
          "REFUSED" in grab and short(BIND_IP, f"9.{REV46}", "PTR") == "nas46.lan.test.", grab[-300:])

    # covers: agent:post.zones -
    # covers: agent:post.zones.*.delete -
    edit_vars(lambda v: v["dhcp"].__setitem__("interfaces", ["nosuch0"]))
    before_dns, before_conf = vars_dns(), zone_list()
    st, res = agent("/v1/zones", {"name": "refused.lan"})
    check("add refused when the apply's settings check refuses (an interface this host lacks), saying why",
          st == 400 and "not added" in res["error"] and "nosuch0" in res["error"]
          and "nothing changed" in res["error"] and "failed too" not in res["error"], (st, res))
    check("refused add: nothing changed (the vars, BIND's zone list, no zone file, BIND does not serve it)",
          vars_dns() == before_dns and zone_list() == before_conf
          and not os.path.exists(f"{W}/bind9/data/db.refused.lan") and status(BIND_IP, "refused.lan") != "NOERROR"
          and status(BIND_IP, REV45) == "NOERROR", (vars_dns(), dig(BIND_IP, "refused.lan", "SOA")))
    st, res = agent("/v1/zones/between.lan/delete", {"confirm": "between.lan"})
    check("remove refused the same way, nothing changed (the zone still in the vars and served)",
          st == 400 and "not removed" in res["error"] and "nosuch0" in res["error"]
          and vars_dns() == before_dns and zone_list() == before_conf
          and status(BIND_IP, "between.lan") == "NOERROR", (st, res))
    edit_vars(lambda v: v["dhcp"].__setitem__("interfaces", [iface]))
    st, res = agent("/v1/zones/between.lan/delete", {"confirm": "between.lan"})
    check("remove between applies: accepted, and DHCP's reverse zone and Kea's grant stay",
          st == 200 and status(BIND_IP, "between.lan") != "NOERROR"
          and 'grant "kea-ddns" zonesub PTR DHCID;' in zone_block(zone_list(), REV45)
          and status(BIND_IP, REV45) == "NOERROR", (st, res))

    # Sync now's quick path (manual 1.10.4.28, decision 2.1.10.29): names set by hand and a new subnet's reverse zone
    # published under the running BIND without an apply; a reloaded reverse zone keeps Kea's PTR (2.1.10.7)
    REV47 = f"47.{_rev}.in-addr.arpa"

    def more(v):
        v["dhcp"]["subnets"].append({"subnet": f"{testrun.PREFIX}.47.0/24", "name": "lab47", "vlan": 47,
                                     "pools": [f"{testrun.PREFIX}.47.100 - {testrun.PREFIX}.47.150"], "routers": f"{testrun.PREFIX}.47.1"})
        v["dns"]["dynamic_zone_var"]["A"] += [{"name": "printer47", "ip": f"{testrun.PREFIX}.47.9"},
                                              {"name": "nas45", "ip": f"{testrun.PREFIX}.45.9"}]
    # a client asks for the names before they exist: the filtering resolver caches the NXDOMAIN (2.3.10.11.16)
    asked_before = (status(RES_IP, "printer47.lan.test", "A"), status(RES_IP, "nas45.lan.test", "A"))
    edit_vars(more)
    code = ("from fabriclib.dns.publish_plan_records import publish_plan_records\n"
            "try:\n    print('done', publish_plan_records())\nexcept Exception as e:\n    print('REFUSED', e)")
    r = lib(code)
    check("Sync now's quick path: a new subnet's reverse zone served, with its PTR; a new name served",
          "done" in r.stdout and status(BIND_IP, REV47) == "NOERROR"
          and short(BIND_IP, f"9.{REV47}", "PTR") == "printer47.lan.test."
          and short(BIND_IP, "printer47.lan.test") == f"{testrun.PREFIX}.47.9", r.stdout[-400:] + r.stderr[-600:])
    check("Sync now: the filtering resolver forgets the names it had cached as missing; they resolve through it at "
          "once (2.1.10.46)", asked_before == ("NXDOMAIN", "NXDOMAIN") and "'flushed': " in r.stdout
          and "'flushed': 0" not in r.stdout and "'flush_error': None" in r.stdout
          and short(RES_IP, "printer47.lan.test") == f"{testrun.PREFIX}.47.9"
          and short(RES_IP, "nas45.lan.test") == f"{testrun.PREFIX}.45.9",
          (asked_before, r.stdout[-400:], short(RES_IP, "printer47.lan.test")))
    # without the flush the resolver keeps its NXDOMAIN: what the flush is for
    late = status(RES_IP, "late47.lan.test", "A")
    edit_vars(lambda v: v["dns"]["dynamic_zone_var"]["A"].append({"name": "late47", "ip": f"{testrun.PREFIX}.47.19"}))
    r = lib("from fabriclib.dns.publish_plan_records import publish_plan_records\n"
            "print('done', publish_plan_records(flush=lambda v, names: {'flushed': 0, 'error': None}))")
    kept = status(RES_IP, "late47.lan.test", "A")
    flush = ("from fabriclib.dns_filter.flush_published_names import flush_published_names\n"
             "print(flush_published_names({'install_resolver': True}, {'names': ['late47.lan.test.'], 'trees': []}))")
    r2 = lib(flush)
    check("negative: published without the flush, the resolver still answers its cached NXDOMAIN though BIND has "
          "the name; flushed, it answers", late == "NXDOMAIN" and "done" in r.stdout
          and short(BIND_IP, "late47.lan.test") == f"{testrun.PREFIX}.47.19" and kept == "NXDOMAIN"
          and "'flushed': 1" in r2.stdout and short(RES_IP, "late47.lan.test") == f"{testrun.PREFIX}.47.19",
          (late, kept, r.stdout[-300:], r2.stdout[-300:] + r2.stderr[-300:]))
    sh("docker stop bind9-resolver")
    r = lib(flush)
    sh("docker start bind9-resolver")
    check("negative: the resolver not answering: the flush says so, not raised", "'flushed': 0" in r.stdout
          and "did not forget late47.lan.test" in r.stdout, r.stdout[-300:] + r.stderr[-300:])
    until(lambda: status(RES_IP, "lan.test") == "NOERROR", 30)
    check("Sync now's quick path: a changed reverse zone reloaded with fabric's new PTR, Kea's PTR kept",
          short(BIND_IP, f"9.{REV45}", "PTR") == "nas45.lan.test."
          and short(BIND_IP, f"120.{REV45}", "PTR") == "laptop9.dhcp.lan.test.",
          (short(BIND_IP, f"9.{REV45}", "PTR"), short(BIND_IP, f"120.{REV45}", "PTR"), r.stdout[-300:]))
    check("Sync now's quick path: nothing restarted (BIND's container kept running)",
          sh("docker inspect -f '{{.RestartCount}} {{.State.Running}}' bind9", ok=False).stdout.strip() == "0 true")
    r = lib(code)
    check("a second run finds nothing to change and reloads nothing", "'zones': []" in r.stdout
          and "'config': False" in r.stdout, r.stdout[-400:])
    # DNS' Apply with a reverse zone whose deployed file holds Kea's kept PTR (its block after fabric's render): the
    # kept block is not a change, so no zone is swapped (2.3.8.3.22's finding), and Kea's PTR is still served
    kept_file = open(f"{W}/bind9/data/db.{REV45}").read()
    r = lib("from fabriclib.dns.apply_dns import apply_dns\nprint('DONE', apply_dns('tester', source='cli'))")
    again = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else ""
    check("DNS' Apply after Kea's registration, nothing changed: no zone swapped, Kea's PTR still served",
          "kept from DHCP's registrations" in kept_file and again.startswith("DONE") and "'zones': []" in again
          and short(BIND_IP, f"120.{REV45}", "PTR") == "laptop9.dhcp.lan.test.", (again, r.stderr[-300:]))
    edit_vars(lambda v: v["dhcp"].__setitem__("interfaces", ["nosuch0"]))
    before_conf = zone_list()
    r = lib(code)
    check("refused when the apply's settings check refuses (an interface this host lacks), nothing changed",
          "REFUSED" in r.stdout and "nothing changed" in r.stdout and zone_list() == before_conf, r.stdout[-400:])
    edit_vars(lambda v: v["dhcp"].__setitem__("interfaces", [iface]))

    # ---- TSIG keys by mode, Edit names and records with their aliases (2.1.4.12 to 2.1.4.14, manual 1.4.1.9.6),
    # against the real BIND: the key's client updates its names with the same secret, at each DNS' Apply
    apply_code = "from fabriclib.dns.apply_dns import apply_dns\nprint('DONE', apply_dns('tester', source='cli'))"

    def apply_now():
        r = lib(apply_code)
        return "DONE" in r.stdout, r.stdout[-300:] + r.stderr[-600:]

    def get(path):
        c = UConn("x")
        c.request("GET", path)
        r = c.getresponse()
        return r.status, json.loads(r.read().decode() or "null")

    def vars_now():
        with open(f"{W}/fabric/config/vars.yaml") as f:
            return yaml.safe_load(f)

    def key_of(name):
        return next((k for k in vars_now().get("tsig_keys") or [] if k["name"] == name), None)

    def challenge(keyfile, name):
        """An RFC 2136 update of _acme-challenge.<name>.lan.test signed with the key: True when BIND took it."""
        out = sh(f"printf 'server {BIND_IP}\\nzone lan.test\\nupdate add _acme-challenge.{name}.lan.test. 60 TXT "
                 f"\"t\"\\nsend\\n' | nsupdate -k {keyfile} 2>&1", ok=False)
        return out.returncode == 0 and "REFUSED" not in out.stdout

    for rtype, name, value in (("A", "proxy", "10.9.8.60"), ("A", "nas2", "10.9.8.61"), ("CNAME", "web", "proxy"),
                               ("CNAME", "wiki", "web.lan.test."), ("CNAME", "out", "proxy.elsewhere.test."),
                               ("CNAME", "loop1", "loop2"), ("CNAME", "loop2", "loop1")):
        field = "ip" if rtype == "A" else "target"
        agent("/v1/zones/dynamic_zone_var/records", {"type": rtype, "name": name, field: value})
    ok, said = apply_now()
    check("TSIG: the zone's records published for the picks (proxy, its aliases web and wiki, others)",
          ok and short(BIND_IP, "web.lan.test") != "", said)
    st, res = get("/v1/tsig-choices/lan.test")
    proxy = next((c for c in res or [] if c.get("name") == "proxy"), {}) if st == 200 else {}
    # covers: agent:get.tsig-choices.* +
    check("GET /v1/tsig-choices/<zone>: the zone's records, proxy with its aliases (a chain included; not a CNAME "
          "into another zone, nor a loop)", st == 200 and proxy.get("address") and proxy.get("aliases") == ["web", "wiki"],
          (st, res))
    st, res = get("/v1/tsig-choices/nowhere.test")
    # covers: agent:get.tsig-choices.* -
    check("GET /v1/tsig-choices of a zone fabric does not serve -> 400, naming it",
          st == 400 and "nowhere.test" in res.get("error", ""), (st, res))

    st, res = agent("/v1/tsig", {"name": "acme-px", "zone": "lan.test", "scope": "acme", "hosts": [],
                                 "with_aliases": ["proxy"]})
    # covers: agent:post.tsig +
    check("ACME (DNS-01) key made with proxy and its aliases, published at once",
          st == 200 and res.get("published") and key_of("acme-px").get("records_with_aliases") == ["proxy"], (st, res))
    secret = res.get("secret", "")
    with open(f"{W}/acme-px.key", "w") as f:            # nsupdate reads the key from a file, never the command line
        f.write(f'key "acme-px" {{ algorithm hmac-sha256; secret "{secret}"; }};\n')
    kf = f"{W}/acme-px.key"
    check("BIND: the record and every alias pointing at it, a chain included, may be updated with the key",
          challenge(kf, "proxy") and challenge(kf, "web") and challenge(kf, "wiki"))
    check("BIND: a CNAME into another zone, a loop and an unpicked record are refused",
          not challenge(kf, "out") and not challenge(kf, "loop1") and not challenge(kf, "nas2"))

    st, res = agent("/v1/tsig/acme-px/update", {"add": ["nas2"]})
    ok, said = apply_now()
    # covers: agent:post.tsig.*.update +
    check("Edit names: nas2 added through POST /v1/tsig/<name>/update; after DNS' Apply BIND takes it with the same "
          "secret", st == 200 and ok and challenge(kf, "nas2") and challenge(kf, "proxy"), (st, res, said))
    st, res = agent("/v1/tsig/acme-px/update", {"drop": ["nas2"]})
    ok, said = apply_now()
    check("Edit names: nas2 removed; after DNS' Apply BIND refuses it, the rest still works",
          st == 200 and ok and not challenge(kf, "nas2") and challenge(kf, "web"), (st, res, said))
    agent("/v1/zones/dynamic_zone_var/records", {"type": "CNAME", "name": "late", "target": "proxy"})
    ok, said = apply_now()
    check("a CNAME made later pointing at proxy is granted at the next DNS' Apply (the aliases follow the zone)",
          ok and challenge(kf, "late"), said)
    audit = open(f"{W}/fabric/archive/audit.log").read()
    check("...and its record's audit entry names the key it widened", "late" in audit
          and "tsig=acme-px may update its _acme-challenge" in audit, audit[-400:])
    cn = vars_dns()["dynamic_zone_var"]["CNAME"]
    st, _ = agent("/v1/zones/dynamic_zone_var/records/delete",
                  {"type": "CNAME", "index": next(i for i, r in enumerate(cn) if r["name"] == "web"), "name": "web"})
    ok, said = apply_now()
    check("a CNAME removed loses its grant at the next DNS' Apply (and the chain through it)",
          st == 200 and ok and not challenge(kf, "web") and not challenge(kf, "wiki") and challenge(kf, "proxy"), said)

    before = vars_now()
    for body, why in (({"drop_with_aliases": ["proxy"]}, "remove the key instead"),
                      ({"add": ["printer"]}, "not a record of lan.test"),
                      ({"add_with_aliases": ["proxy"]}, "already granted"),
                      ({"add": ["bad name"]}, "not valid as a record name"),
                      ({"scope": "any_name"}, "ACME (DNS-01) key"),
                      ({"add": "proxy"}, "must be a list of text"),
                      ({"secret": "x"}, "cannot change secret"),
                      ({}, "nothing to change")):
        st, res = agent("/v1/tsig/acme-px/update", body)
        # covers: agent:post.tsig.*.update -
        check(f"Edit names refused ({why}): 400, says why, vars.yaml unchanged",
              st == 400 and why in res.get("error", "") and vars_now() == before, (st, res))
    st, res = agent("/v1/tsig/ghost/update", {"add": ["proxy"]})
    check("Edit names of a key no longer there: 400, named", st == 400 and "no TSIG key named 'ghost'" in res["error"])

    # ---- the command line reaches the same units (fabricctl tsig add / update; --no-apply: DNS' Apply after)
    def tsig_cli(*argv, answers=""):
        r = lib("import sys\nfrom fabriclib.dns.run_tsig_command import run_tsig_command\n"
                f"sys.exit(run_tsig_command({list(argv[1:])!r}))", stdin=answers)     # argv after `fabricctl`
        return r.returncode, r.stdout + r.stderr

    code, out = tsig_cli("tsig", "add", "cli-acme", "--mode", "acme", "--record", "nas2", "--record-with-aliases",
                         "proxy", "--no-apply")
    # covers: cli:tsig.add +
    check("tsig add --mode acme: a record and a record with its aliases of the zone",
          code == 0 and key_of("cli-acme").get("records") == ["nas2"]
          and key_of("cli-acme").get("records_with_aliases") == ["proxy"], out)
    before = vars_now()
    for argv, why in ((("tsig", "add", "cli-bad", "--mode", "acme", "--record", "printer"), "not a record of lan.test"),
                      (("tsig", "add", "cli-bad", "--mode", "acme", "--any-name"), "--mode acme takes only"),
                      (("tsig", "update", "cli-acme", "--drop-record", "ghost"), "ghost is not granted"),
                      (("tsig", "update", "cli-acme", "--add-record-with-aliases", "late"), "not an A or AAAA"),
                      (("tsig", "update", "cli-acme", "--add-record", "x", "--record", "y"), "one or the other")):
        code, out = tsig_cli(*argv, "--no-apply")
        # covers: cli:tsig.add cli:tsig.update -
        check(f"refused: fabricctl {' '.join(argv[:3])} … ({why}): exit 1, says why, nothing changed",
              code == 1 and why in out and vars_now() == before, out[-300:])
    code, out = tsig_cli("tsig", "update", "cli-acme", "--add-record", "late", "--drop-record-with-aliases", "proxy",
                         "--no-apply")
    # covers: cli:tsig.update +
    check("tsig update --add-record/--drop-record-with-aliases: one at a time, the rest kept",
          code == 0 and key_of("cli-acme").get("records") == ["nas2", "late"]
          and "records_with_aliases" not in key_of("cli-acme"), out)
    code, out = tsig_cli("tsig", "update", "cli-acme", "--add-record-with-aliases", "proxy", "--no-apply")
    tsig_cli("tsig", "add", "cli-swap", "--mode", "custom", "--record", "nas2", "--no-apply")
    code, out = tsig_cli("tsig", "update", "cli-swap", "--record-with-aliases", "proxy", "--no-apply")
    check("tsig update --record-with-aliases replaces the key's records with aliases (its names kept)",
          code == 0 and (key_of("cli-swap") or {}).get("records_with_aliases") == ["proxy"]
          and (key_of("cli-swap") or {}).get("records") == ["nas2"], out[-300:])
    code, out = tsig_cli("tsig", "update", "cli-swap", "--any-name", "--no-apply")
    check("tsig update --any-name replaces every name, records with aliases too",
          code == 0 and (key_of("cli-swap") or {}).get("any_name") is True
          and not (key_of("cli-swap") or {}).get("records") and not (key_of("cli-swap") or {}).get("records_with_aliases"),
          out[-300:])
    tsig_cli("tsig", "remove", "cli-swap", "--no-apply")
    code, out = tsig_cli("tsig", "list")
    # covers: cli:tsig.list +
    check("tsig list: the mode, and the names a record with its aliases covers today",
          code == 0 and "mode: ACME (DNS-01)" in out and "proxy and its aliases (_acme-challenge.proxy.lan.test, "
          "_acme-challenge.late.lan.test)" in out, out[-600:])
    order = [c["name"] for c in json.loads(lib("import json\nfrom fabriclib.common.load_vars import load_vars\n"
                                               "from fabriclib.dns.key_record_choices import key_record_choices\n"
                                               "print(json.dumps(key_record_choices(load_vars(), 'lan.test')))")
                                           .stdout)]
    n_proxy, n_late = order.index("proxy") + 1, order.index("late") + 1
    code, out = tsig_cli("tsig", "add", "cli-ask", "--no-apply", answers=f"\n\n{n_late}, {n_proxy}+\n")
    # covers: ask:tsig.mode ask:tsig.zone ask:tsig.records +
    check("tsig add with no scope asks: the mode (Enter: ACME), the zone (Enter: the site's), the records by number "
          "('+': with its aliases)", code == 0 and key_of("cli-ask").get("records") == ["late"]
          and key_of("cli-ask").get("records_with_aliases") == ["proxy"], out[-500:])
    code, out = tsig_cli("tsig", "add", "cli-ask2", "--no-apply", answers="2\n\n1\nnas2, printer\n")
    # covers: ask:tsig.custom_scope ask:tsig.hosts +
    check("Custom asked: listed hosts, any names typed", code == 0
          and key_of("cli-ask2").get("records") == ["nas2", "printer"], out[-400:])
    code, out = tsig_cli("tsig", "add", "cli-ask3", "--no-apply", answers="2\n\n3\nTXT, A\n")
    # covers: ask:tsig.types +
    check("Custom asked: any name with the record types typed", code == 0 and key_of("cli-ask3").get("any_name")
          and key_of("cli-ask3").get("record_types") == ["TXT", "A"], out[-400:])
    before = vars_now()
    for answers, why, ids in (("7\n", "answer a number from 1 to 2", "ask:tsig.mode"),
                              ("1\n99\n", "answer a number from 1 to", "ask:tsig.zone"),
                              ("1\n\nzz\n", "'+' only after an A or AAAA record", "ask:tsig.records"),
                              (f"1\n\n{order.index('late') + 1}+\n", "'+' only after an A or AAAA record",
                               "ask:tsig.records"),
                              ("2\n\n9\n", "answer a number from 1 to 3", "ask:tsig.custom_scope"),
                              ("2\n\n1\n\n", "no names given", "ask:tsig.hosts"),
                              ("2\n\n3\nA B;\n", "invalid record_types", "ask:tsig.types")):
        code, out = tsig_cli("tsig", "add", "cli-never", "--no-apply", answers=answers)
        # covers: ask:tsig.mode ask:tsig.zone ask:tsig.records ask:tsig.custom_scope ask:tsig.hosts ask:tsig.types -
        check(f"refused at the question ({ids}): says why, no key made", code == 1 and why in out
              and vars_now() == before, out[-400:])

    # ---- 2.1.4.12: a record removed takes its grant from the zone's ACME keys, with a note; a Custom key keeps it
    a = vars_dns()["dynamic_zone_var"]["A"]
    st, _ = agent("/v1/zones/dynamic_zone_var/records/delete",
                  {"type": "A", "index": next(i for i, r in enumerate(a) if r["name"] == "nas2"), "name": "nas2"})
    check("a record removed: dropped from the ACME key that named it, with a note on the key and in the audit",
          st == 200 and (key_of("cli-acme") or {}).get("records") == ["late"]
          and "nas2 dropped" in str((key_of("cli-acme") or {}).get("notes"))
          and "key=cli-acme dropped nas2" in open(f"{W}/fabric/archive/audit.log").read(), key_of("cli-acme"))
    check("...a Custom key that names it keeps it", (key_of("cli-ask2") or {}).get("records") == ["nas2", "printer"])
    for name in ("acme-px", "cli-acme", "cli-ask", "cli-ask2", "cli-ask3"):
        agent(f"/v1/tsig/{name}/delete", {})
    ok, said = apply_now()
    check("BIND refuses the removed key", ok and not challenge(kf, "proxy"), said)

    # ---- linked zones (1.4.1.14, 2.1.4.19): tests/zones/links.py, with this harness
    sys.path.insert(0, os.path.join(REPO, "tests", "zones"))
    import links as linked  # noqa: E402
    h = types.SimpleNamespace(check=check, agent=agent, lib=lib, short=short, status=status, dig=dig, until=until, sh=sh,
                              edit_vars=edit_vars, testrun=testrun, W=W, LIB=LIB, IMAGE=IMAGE, BIND_IP=BIND_IP, RES_IP=RES_IP,
                              deploy_resolver=lambda: lib(DEPLOY_RESOLVER))
    linked.link_checks(h)
finally:
    if agent_proc:
        agent_proc.terminate()
    testrun.remove("container", "bind9", "bind9-resolver",
                   *(testrun.name(n) for n in ("linked-a", "linked-b", "linked-shut")))        # links.py's servers
    testrun.remove("network", NET, testrun.name("links_test_net"), testrun.name("linkcli_test_net"))

print(f"\n{'all passed' if not FAILED else f'{FAILED} failed'}")
sys.exit(1 if FAILED else 0)
