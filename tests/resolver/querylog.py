#!/usr/bin/env python3
"""The DNS filter's query log and statistics (manual 1.12.2.13, 1.12.3.7) with a real Postgres (the pinned image, named as
fabric runs it): ingesting the resolver's log files, rewrites marking their queries, reading on from where it stopped
(a rotated file too), purging at 7 days while statistics stay, searches and statistics, and what must be refused; the
reads never ingest (2.1.12.10): before the timer's first run they say the log is not read yet, a new line waits for
the next run, and each says when the log was last read.

    sudo python3 tests/resolver/querylog.py      (needs Docker)
"""
import datetime
import io
import os
import shutil
import subprocess
import sys
import time
from contextlib import redirect_stderr, redirect_stdout

import yaml

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "tests", "common"))
import test_run as testrun  # noqa: E402
# postgres is the product's name (its query log reads it): one such run at a time (manual 3.1.2.6)
LOCK = testrun.product_names_lock("resolver querylog").__enter__()
W = os.environ.get("FABRIC_TEST_OUT", "/tmp/fabric-tests") + "/querylog"
FAILED = 0


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {str(detail)[:400]}"))


def sh(cmd, ok=True):
    res = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True)
    if ok and res.returncode != 0:
        raise SystemExit(f"command failed: {cmd}\n{res.stderr}")
    return res


sys.path.insert(0, os.path.join(REPO, "src"))
from fabriclib.common.errors import ValidationError  # noqa: E402
from fabriclib.dns_filter.common.list_zone import list_zone  # noqa: E402
from fabriclib.dns_filter.dns_filter_stats import dns_filter_stats  # noqa: E402
from fabriclib.dns_filter.ingest_dns_log import ingest_dns_log  # noqa: E402
from fabriclib.dns_filter.read_query_log import read_query_log  # noqa: E402
from fabriclib.dns_filter.run_dns_filter_command import run_dns_filter_command  # noqa: E402
from fabriclib.rbac.permissions import BUNDLES  # noqa: E402
from fabriclib.rbac.required_permission import required_permission  # noqa: E402

URL = "https://lists.example/test.txt"
ZONE = list_zone(URL)
LOG = f"{W}/resolver/log"
V = {"deploy_base_dir": W, "install_resolver": True, "install_keycloak": True, "ip_adguard": "127.0.0.1",
     "dns_filter_lists": [{"name": "Test list", "url": URL}],       # AdGuard: nothing listens there
     "host_ip": "192.168.1.10"}                 # fabric's own (2.1.12.12): this, fabric_subnet's default, loopback


def stamp(ago=0):
    t = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=ago)
    return t.strftime("%d-%b-%Y %H:%M:%S.") + f"{t.microsecond // 1000:03d}"


def query(client, port, name, ago=0, view="everyone"):
    return (f"{stamp(ago)} client @0x7f00 {client}#{port} ({name}): view {view}: query: {name} IN A +E(0)K "
            f"(10.255.0.33)\n")


def rewrite(client, port, name, action, via, ago=0, view="everyone"):
    return (f"{stamp(ago)} client @0x7f00 {client}#{port} ({name}): view {view}: rpz QNAME {action} rewrite "
            f"{name}/A/IN via {via}\n")


def response(client, port, name, rcode, ago=0, view="everyone"):
    return (f"{stamp(ago)} client @0x7f00 {client}#{port} ({name}): view {view}: response: {name} IN A {rcode} "
            f"+E(0)K 0 0 0\n")


def append(name, text):
    with open(f"{LOG}/{name}", "a") as f:
        f.write(text)


def dnsf(v, *argv):
    """fabricctl dns-filter …, as the CLI routes it (fabriclib/cli.py): its exit status and output (stdout and
    stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = run_dns_filter_command(v, list(argv))
    return code, out.getvalue() + err.getvalue()


def psql(sql, user="fabric_dnslog", db="dnslog"):
    return subprocess.run(["docker", "exec", "-i", "postgres", "psql", "-X", "-At", "-U", user, "-d", db],
                          input=sql, capture_output=True, text=True)


# ---- the permission: admins only (2.1.12.4); the statistics for the DNS filter's managers
check("POST /v1/dns-filter/querylog needs dns:querylog; GET /v1/dns-filter needs dns:filter",
      required_permission("POST", ["dns-filter", "querylog"]) == "dns:querylog"
      and required_permission("GET", ["dns-filter"]) == "dns:filter")
check("dns:querylog is in the admin bundle only (not network operators, not auditors)",
      "dns:querylog" in BUNDLES["admin"] and not [b for b, p in BUNDLES.items() if b != "admin" and "dns:querylog" in p])
check("off: without Postgres (install_keycloak false) the query log says so",
      "Postgres" in ingest_dns_log({**V, "install_keycloak": False}).get("off", ""))
NOPG = {**V, "install_keycloak": False}
OFF = "the query log is off: Postgres is not installed (install_keycloak: false)"
outs = {cmd: dnsf(NOPG, cmd) for cmd in ("ingest", "log", "stats")}
# covers: cli:dns-filter.ingest cli:dns-filter.log cli:dns-filter.stats -
check("fabricctl dns-filter ingest, log and stats refused without Postgres: exit 2, saying the query log is off",
      all(code == 2 and OFF in out for code, out in outs.values()), outs)

pg = sh([sys.executable, os.path.join(REPO, "tests", "image_ref.py"), "postgres"]).stdout.strip()
try:
    testrun.remove("container", "postgres")
    shutil.rmtree(W, ignore_errors=True)
    os.makedirs(LOG)
    os.makedirs(f"{W}/fabric/config")
    with open(f"{W}/fabric/config/fabric-secrets.yml", "w") as f:
        yaml.safe_dump({"adguard_api_password": "test-only"}, f)
    sh(["docker", "run", "-d", "--name", "postgres", *testrun.labels(), "-e", "POSTGRES_USER=fabric_admin", "-e", "POSTGRES_DB=keycloak",
        "-e", "POSTGRES_PASSWORD=test-only-password", pg])
    for _ in range(60):
        if sh("docker exec postgres pg_isready -U fabric_admin -d keycloak", ok=False).returncode == 0:
            break
        time.sleep(1)
    time.sleep(2)

    append("query.log", query("192.168.1.20", 4001, "ads.example", 30) + query("192.168.1.20", 4002, "www.example.org", 29)
           + query("192.168.1.21", 4003, "deep.sub.ads.example", 28) + query("192.168.1.21", 4004, "ok.example", 27)
           + query("192.168.1.22", 4005, "old.example", 8 * 86400) + "a line that is not a query\n")
    append("rpz.log", rewrite("192.168.1.20", 4001, "ads.example", "NXDOMAIN", f"ads.example.{ZONE}", 30)
           + rewrite("192.168.1.21", 4003, "deep.sub.ads.example", "NXDOMAIN", f"*.ads.example.{ZONE}", 28)
           + rewrite("192.168.1.21", 4004, "ok.example", "PASSTHRU", "ok.example.owner.rpz", 27)
           + rewrite("192.168.1.22", 4005, "old.example", "NXDOMAIN", f"old.example.{ZONE}", 8 * 86400))
    early = (dns_filter_stats(V), read_query_log(V), dnsf(V, "stats"))
    check("negative: before the timer's first run (no database yet) the reads say the log is not read yet, and make "
          "nothing (the timer alone ingests, 2.1.12.10)",
          all("not read yet" in r.get("off", "") for r in early[:2]) and early[2][0] == 2
          and "not read yet" in early[2][1] and "the query log is on, but" in early[2][1]
          and "is off" not in early[2][1]
          and psql("SELECT 1;", user="fabric_admin", db="keycloak").returncode == 0
          and psql("SELECT datname FROM pg_database WHERE datname = 'dnslog';", user="fabric_admin",
                   db="keycloak").stdout.strip() == "", early)
    r = ingest_dns_log(V)
    check("ingest: the database made, the queries and rewrites read, a stray line counted",
          r.get("created") and r["queries"] == 5 and r["rewrites"] == 4 and r["skipped"] == 1, r)
    other = psql("CREATE ROLE other_role LOGIN;", user="fabric_admin", db="keycloak")
    refused = psql("SELECT 1;", user="other_role")
    check("isolation: another role cannot connect to dnslog (CONNECT revoked from PUBLIC)",
          other.returncode == 0 and refused.returncode != 0 and "permission denied" in refused.stderr, refused.stderr)
    log = read_query_log(V)["entries"]
    check("the log: newest first, 8-day-old rows purged (7 days)",
          [e["name"] for e in log] == ["ok.example", "deep.sub.ads.example", "www.example.org", "ads.example"], log)
    blocked = read_query_log(V, blocked_only=True)["entries"]
    check("a rewrite marks its query: blocked, with the action, the list's zone and its name",
          [(e["name"], e["action"], e["zone"], e["list"], e["blocked"]) for e in blocked]
          == [("deep.sub.ads.example", "NXDOMAIN", ZONE, "Test list", True),
              ("ads.example", "NXDOMAIN", ZONE, "Test list", True)], blocked)
    passed = [e for e in log if e["name"] == "ok.example"][0]
    check("an owner's allow is recorded as PASSTHRU via owner.rpz, not blocked",
          (passed["action"], passed["zone"], passed["blocked"]) == ("PASSTHRU", "owner.rpz", False), passed)
    check("search by client (an address or a network) and by name (it and every name below it)",
          [e["name"] for e in read_query_log(V, client="192.168.1.21")["entries"]] == ["ok.example",
                                                                                       "deep.sub.ads.example"]
          and len(read_query_log(V, client="192.168.1.0/24")["entries"]) == 4
          and [e["name"] for e in read_query_log(V, name="ads.example")["entries"]] == ["deep.sub.ads.example",
                                                                                         "ads.example"]
          and read_query_log(V, name="s.example")["entries"] == [])
    s = dns_filter_stats(V)
    check("statistics: the 7 days' totals and the 24 hours by hour, no client addresses",
          s["week"] == {"queries": 4, "blocked": 2, "own": 0} and sum(h["queries"] for h in s["hours"]) == 4
          and "192.168" not in str(s), s)
    check("statistics: per list (its name) and per rules zone; the most blocked names",
          {(z["list"] or z["zone"], z["blocked"]) for z in s["zones"]} == {("Test list", 2), ("owner.rpz", 0)}
          and {(t["name"], t["count"]) for t in s["top_blocked"]} == {("ads.example", 1), ("deep.sub.ads.example", 1)},
          s)
    kept = psql("SELECT count(*) FROM stats_hourly WHERE zone = '' AND hour < now() - interval '7 days';").stdout.strip()
    check("statistics stay past 7 days (90): the old hour's count kept though its query is gone", kept == "1", kept)

    # fabricctl dns-filter stats | log | ingest, as the CLI routes them (manual 1.12.2.13)
    code, out = dnsf(V, "stats")
    # covers: cli:dns-filter.stats +
    check("fabricctl dns-filter stats: the 7 days' totals and share, per list, the most blocked names, exit 0",
          code == 0 and "last 7 days: 4 queries, 2 blocked (50.0%)" in out and "Test list: 2 blocked" in out
          and "ads.example  (Test list)" in out and "192.168" not in out, out)
    code, out = dnsf(V, "log", "--client", "192.168.1.21")
    code2, out2 = dnsf(V, "log", "--blocked", "--limit", "1")
    # stderr's two notes (when the log was read; fabric's own hidden) are not the log's lines
    rows = [ln for ln in out.splitlines() if not ln.startswith("(")]
    # covers: cli:dns-filter.log +
    check("fabricctl dns-filter log: newest first, by client; a block names its action and list; --blocked --limit",
          code == 0 and len(rows) == 2 and "ok.example" in rows[0] and "PASSTHRU via owner.rpz" in rows[0]
          and "deep.sub.ads.example" in rows[1] and "NXDOMAIN via Test list" in rows[1]
          and code2 == 0 and len(out2.splitlines()) == 3 and "deep.sub.ads.example" in out2
          and "(the resolver's log as read at " in out2, (out, out2))
    refusals = {why: dnsf(V, "log", *args) for why, args in (
        ("a limit of 0", ["--limit", "0"]), ("an option without its value", ["--client"]),
        ("an unknown option", ["--since", "1h"]), ("a name that is not one", ["--name", "bad name!"]))}
    # covers: cli:dns-filter.log -
    check("fabricctl dns-filter log refuses a limit of 0, an option without its value, an unknown option and a bad "
          "name: exit 1, saying why", all(code == 1 and out.startswith("refused: ") for code, out in refusals.values())
          and "limit must be 1 to 500" in refusals["a limit of 0"][1]
          and "missing value: --client" in refusals["an option without its value"][1]
          and "unknown option or missing value: --since" in refusals["an unknown option"][1]
          and "is not a DNS name" in refusals["a name that is not one"][1], refusals)
    append("query.log", query("192.168.1.50", 4101, "cli-ingest.example"))
    # a read never ingests (2.1.12.10): the new line waits for the timer's run; the reads say when that last was
    week = dns_filter_stats(V)["week"]
    unread = read_query_log(V, client="192.168.1.50")
    check("a read never ingests: the log's new line is not in a search or the statistics until the timer runs; both "
          "say when the log was last read (ingest.json's time, within a minute)",
          unread["entries"] == [] and dns_filter_stats(V)["week"] == week
          and abs(time.time() - (unread["as_of"] or 0)) < 60 and dns_filter_stats(V)["as_of"] == unread["as_of"],
          (unread, week))
    code, out = dnsf(V, "ingest", "--scheduled")
    # covers: cli:dns-filter.ingest +
    check("fabricctl dns-filter ingest (as its timer runs it): the new line read, exit 0; the log shows it",
          code == 0 and out.strip() == "query log: 1 queries, 0 answers and 0 rewrites read, 0 blocked by a list"
          and [e["name"] for e in read_query_log(V, client="192.168.1.50")["entries"]] == ["cli-ingest.example"],
          out)
    code, out = dnsf(V, "stats", "--week")
    check("fabricctl dns-filter stats with an unknown word: refused with the usage", code == 2 and "usage:" in out,
          out)

    # a client group (1.12.2.15, 1.12.3.6): its view on its query, and its own rule's rewrite on it (no chained views)
    append("query.log", query("192.168.1.40", 7001, "tracker.example", 5, view="kids")
           + query("192.168.1.40", 7002, "kids-only.example", 4, view="kids"))
    append("rpz.log", rewrite("192.168.1.40", 7002, "kids-only.example", "NXDOMAIN", "kids-only.example.group-kids.rpz",
                              4, view="kids"))
    ingest_dns_log(V)
    kid = {e["name"]: e for e in read_query_log(V, client="192.168.1.40")["entries"]}
    check("groups: each query carries its group's view; the group's own rule is on its query (group-kids.rpz)",
          set(kid) == {"tracker.example", "kids-only.example"} and kid["tracker.example"]["view"] == "kids"
          and not kid["tracker.example"]["blocked"]
          and (kid["kids-only.example"]["zone"], kid["kids-only.example"]["blocked"]) == ("group-kids.rpz", True), kid)

    # an NXDOMAIN no rewrite explains is asked of AdGuard (1.12.3.7); AdGuard not answering is said, the rest kept
    append("query.log", query("192.168.1.41", 7101, "maybe-listed.example", 3)
           + response("192.168.1.41", 7101, "maybe-listed.example", "NXDOMAIN", 3))
    r = ingest_dns_log(V)
    one = read_query_log(V, client="192.168.1.41")["entries"]
    check("AdGuard not answering: the query kept, not marked, and the run says why",
          r["queries"] == 1 and r["adguard"] == 0 and "not answering" in (r["adguard_error"] or "")
          and [(e["name"], e["blocked"]) for e in one] == [("maybe-listed.example", False)], (r, one))

    # each answer kept (2.1.12.16, manual 1.12.3.18): the response line after its query
    append("query.log", query("192.168.1.42", 7201, "fine.example", 9) + response("192.168.1.42", 7201, "fine.example", "NOERROR", 9)
           + query("192.168.1.42", 7202, "gone.example", 8) + response("192.168.1.42", 7202, "gone.example", "NXDOMAIN", 8)
           + query("192.168.1.42", 7203, "broken.example", 20) + response("192.168.1.42", 7203, "broken.example", "SERVFAIL", 7)
           + query("192.168.1.42", 7204, "unanswered.example", 6))
    r = ingest_dns_log(V)
    got = {e["name"]: e for e in read_query_log(V, client="192.168.1.42")["entries"]}
    check("each query keeps what the resolver answered it (a slow SERVFAIL, 13 s after its query, too); a query "
          "whose response is not in the log yet keeps none; none of them is marked blocked without AdGuard's word",
          r["answers"] == 3 and {n: e["answer"] for n, e in got.items()} == {
              "fine.example": "NOERROR", "gone.example": "NXDOMAIN", "broken.example": "SERVFAIL",
              "unanswered.example": None} and not any(e["blocked"] for e in got.values()), (r, got))
    append("query.log", response("192.168.1.42", 7204, "unanswered.example", "NOERROR", 5)
           + response("192.168.1.42", 7999, "nobody-asked.example", "NOERROR", 5))
    r = ingest_dns_log(V)
    late = {e["name"]: e["answer"] for e in read_query_log(V, client="192.168.1.42")["entries"]}
    check("a response read by a later run than its query still lands on it; one with no query adds no row",
          r["queries"] == 0 and r["answers"] == 2 and late["unanswered.example"] == "NOERROR"
          and "nobody-asked.example" not in late and late["broken.example"] == "SERVFAIL", (r, late))
    old = {e["name"]: e["answer"] for e in read_query_log(V, client="192.168.1.20")["entries"]}
    check("a row with no response line (as every row from before 0.10.5) keeps no answer, and reads as before",
          old and set(old.values()) == {None}, old)
    code, out = dnsf(V, "log", "--client", "192.168.1.42")
    check("fabricctl dns-filter log prints an answer that is not NOERROR on its line, and when the log was read",
          code == 0 and any(ln.endswith("broken.example  answered SERVFAIL") for ln in out.splitlines())
          and any(ln.endswith("gone.example  answered NXDOMAIN") for ln in out.splitlines())
          and any(ln.endswith(" fine.example") for ln in out.splitlines())
          and "(the resolver's log as read at 20" in out and " UTC; `fabricctl dns-filter ingest` reads it now)" in out,
          out)
    code, out = dnsf(V, "stats")
    check("fabricctl dns-filter stats says first when the log was read",
          code == 0 and out.startswith("(the resolver's log as read at 20"), out[:200])

    # reading the log now (2.1.12.17): the timer's unit started; refused with the query log off
    from fabriclib.dns_filter.start_log_collect import start_log_collect  # noqa: E402
    try:
        start_log_collect({**V, "install_keycloak": False})
        off = ""
    except ValidationError as e:
        off = str(e)
    check("negative: a read of the log is not started while the query log is off, saying why",
          off == "the query log is off: Postgres is not installed (install_keycloak: false)", off)
    try:
        started = start_log_collect(V)
    except ValidationError as e:
        started = str(e)
    # this host has no fabric-dns-log.service: systemd's own refusal is passed on (the sandbox starts the real unit)
    check("negative: where systemd cannot start fabric-dns-log.service the refusal says so, with systemd's words",
          isinstance(started, str) and started.startswith("the query log's read could not start: ")
          and "fabric-dns-log.service" in started, started)

    # reading on: only new lines; a rotated file finished first; Postgres down keeps the lines for the next run
    r = ingest_dns_log(V)
    check("ingest again with nothing new: nothing added", r["queries"] == 0 and r["rewrites"] == 0, r)
    append("query.log", query("192.168.1.30", 5001, "before-rotation.example"))
    os.rename(f"{LOG}/query.log", f"{LOG}/query.log.0")
    append("query.log", query("192.168.1.30", 5002, "after-rotation.example"))
    r = ingest_dns_log(V)
    names = [e["name"] for e in read_query_log(V, client="192.168.1.30")["entries"]]
    check("a rotated log is finished from where it stopped, then the new one read from its start",
          r["queries"] == 2 and sorted(names) == ["after-rotation.example", "before-rotation.example"], (r, names))
    sh("docker stop postgres")
    append("query.log", query("192.168.1.31", 6001, "while-down.example"))
    try:
        ingest_dns_log(V)
        check("Postgres down: refused", False, "accepted")
    except ValidationError as e:
        check("Postgres down: refused, saying why", "query log" in str(e), e)
    place = open(f"{W}/resolver/ingest.json").read()
    code, out = dnsf(V, "ingest")
    # covers: cli:dns-filter.ingest -
    check("fabricctl dns-filter ingest with Postgres down: refused (exit 1) saying why; its place in the log kept",
          code == 1 and out.startswith("refused: the DNS query log (Postgres)")
          and open(f"{W}/resolver/ingest.json").read() == place, out)
    sh("docker start postgres")
    for _ in range(60):
        if sh("docker exec postgres pg_isready -U fabric_admin -d keycloak", ok=False).returncode == 0:
            break
        time.sleep(1)
    time.sleep(2)
    check("…and the lines refused then are read by the next run (the place moved only after Postgres took them)",
          ingest_dns_log(V)["queries"] == 1
          and [e["name"] for e in read_query_log(V, client="192.168.1.31")["entries"]] == ["while-down.example"])
    # fabric's own queries (2.1.12.12, manual 1.12.3.16): hidden by default, shown with the switch or a search for one
    before = dns_filter_stats(V)["week"]
    OWN = {"_ldap._tcp.dc._msdcs.home.arpa": "10.255.0.1", "loopback-own.example": "127.0.0.1",
           "host-own.example": "192.168.1.10", "own-blocked.example": "10.255.0.5"}
    append("query.log", "".join(query(c, 8001 + i, n, 2) for i, (n, c) in enumerate(OWN.items()))
           + query("192.168.1.60", 8100, "dc.home.arpa", 2))
    append("rpz.log", rewrite("10.255.0.5", 8004, "own-blocked.example", "NXDOMAIN", f"own-blocked.example.{ZONE}", 2))
    ingest_dns_log(V)
    plain = read_query_log(V, limit=500)
    names = {e["name"] for e in plain["entries"]}
    check("own queries: hidden by default (fabric_subnet, the gateway 10.255.0.1, host_ip, loopback); the answer says "
          "so and names fabric's own networks",
          not names & set(OWN) and plain["own"] is False
          and plain["own_networks"] == ["10.255.0.0/24", "192.168.1.10/32", "127.0.0.0/8", "::1/128"], plain)
    check("own queries: a LAN device asking for an AD name is client traffic and still shows", "dc.home.arpa" in names)
    shown = read_query_log(V, limit=500, own=True)
    check("own queries: shown with the switch (own=True), the rest still there",
          set(OWN) <= {e["name"] for e in shown["entries"]} and "dc.home.arpa" in {e["name"] for e in shown["entries"]}
          and shown["own"] is True, shown)
    by = {c: read_query_log(V, client=c) for c in ("10.255.0.1", "192.168.1.10", "127.0.0.1", "10.255.0.0/24")}
    check("own queries: a search by one of fabric's own addresses or its network shows them without the switch",
          [e["name"] for e in by["10.255.0.1"]["entries"]] == ["_ldap._tcp.dc._msdcs.home.arpa"]
          and [e["name"] for e in by["192.168.1.10"]["entries"]] == ["host-own.example"]
          and [e["name"] for e in by["127.0.0.1"]["entries"]] == ["loopback-own.example"]
          and len(by["10.255.0.0/24"]["entries"]) == 2 and all(b["own"] for b in by.values()), by)
    lan = {e["name"] for e in read_query_log(V, client="192.168.1.0/24", limit=500)["entries"]}
    check("own queries: a wider search (the LAN's /24 holding host_ip) still hides the host's own",
          "host-own.example" not in lan and "dc.home.arpa" in lan, lan)
    check("own queries: --blocked leaves an own block out by default, shows it with the switch",
          "own-blocked.example" not in {e["name"] for e in read_query_log(V, blocked_only=True)["entries"]}
          and "own-blocked.example" in {e["name"] for e in read_query_log(V, blocked_only=True, own=True)["entries"]})
    check("own queries: a search for ::1 (IPv6 loopback) is a search for fabric's own",
          read_query_log(V, client="::1")["own"] is True)
    after = dns_filter_stats(V)
    check("statistics: every query still counted; the 7 days' own count beside it; the most blocked names without "
          "fabric's own block",
          after["week"]["queries"] - before["queries"] == 5 and after["week"]["own"] - before["own"] == 4
          and "own-blocked.example" not in {t["name"] for t in after["top_blocked"]}
          and after["week"]["blocked"] - before["blocked"] == 1, (before, after))
    code, out = dnsf(V, "log", "--limit", "500")
    code2, out2 = dnsf(V, "log", "--own", "--limit", "500")
    code3, out3 = dnsf(V, "stats")
    # covers: cli:dns-filter.log +
    check("fabricctl dns-filter log: fabric's own hidden (and said so), --own shows them; stats gives the own count",
          code == 0 and "host-own.example" not in out and "dc.home.arpa" in out
          and "(fabric's own queries hidden: 10.255.0.0/24, 192.168.1.10/32" in out and "--own shows them" in out
          and code2 == 0 and all(n in out2 for n in OWN) and "own queries hidden" not in out2
          and code3 == 0 and f"of which fabric's own (its containers and the host): {after['week']['own']}" in out3,
          (out[-400:], out2[-400:], out3))
    refusals = {why: dnsf(V, "log", *args) for why, args in (("--own with a value", ["--own", "yes"]),
                                                               ("--own=yes", ["--own=yes"]))}
    # covers: cli:dns-filter.log -
    check("fabricctl dns-filter log: --own takes no value: --own yes and --own=yes refused (exit 1), saying why",
          all(code == 1 and out.startswith("refused: unknown option or missing value") for code, out in
              refusals.values()), refusals)
    for bad in ("yes", 1, None, "true"):
        try:
            read_query_log(V, own=bad)
            check(f"refused: own={bad!r}", False, "accepted")
        except ValidationError as e:
            check(f"refused: own={bad!r} (only true or false), saying why", "true or false" in str(e), e)
    for args, why in ((dict(client="not-an-address"), "a client that is not an address"),
                      (dict(name="bad name!"), "a name that is not one"),
                      (dict(limit=0), "a limit of 0"), (dict(limit=501), "a limit over 500"),
                      (dict(client="1.2.3.4'; DROP TABLE queries; --"), "SQL in a client")):
        try:
            read_query_log(V, **args)
            check(f"refused: {why}", False, "accepted")
        except ValidationError as e:
            check(f"refused: {why}, saying why", bool(str(e)), e)
    check("the queries table is still there after the refusals",
          psql("SELECT count(*) > 0 FROM queries;").stdout.strip() == "t")
finally:
    testrun.remove("container", "postgres")

print("\nall passed (0 failures)" if not FAILED else f"\n{FAILED} failed")
sys.exit(1 if FAILED else 0)
