#!/usr/bin/env python3
"""The web UI dev preview: the production routes and pages over sample data (a fake agent in the process), edits in
memory only, the console's frame and navigation per bundle (manual 1.8.6), and no way to switch the preview on in the
production server."""
import contextlib
import http.client
import importlib.util
import os
import re
import subprocess
import sys
import time
import urllib.parse

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
WEBUI = os.path.join(REPO, "src", "webui")
UX_WEB = os.path.join(REPO, "src", "ux", "web")          # server.py and the dev preview's devserver.py
sys.path.insert(0, os.path.join(REPO, "src"))
sys.path.insert(0, os.path.join(REPO, "tests", "common"))
from live_forms import greyed, live_forms  # noqa: E402
from webui import views  # noqa: E402
from fabriclib.rbac.permissions import BUNDLES  # noqa: E402

PORT = int(os.environ.get("WEBUI_DEV_PORT", "18765"))
START_WAIT = 60                             # seconds a dev server may take to answer (6 to 15 under WSL's /mnt: 2.3.1.53)
FAILED = 0


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {str(detail)[:300]}"))


def req(method, path, form=None):
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
    body = urllib.parse.urlencode(form) if form is not None else None
    c.request(method, path, body=body, headers={"Content-Type": "application/x-www-form-urlencoded"} if body else {})
    r = c.getresponse()
    data = r.read().decode()
    return r.status, r.getheader("Location"), r.getheader("Content-Security-Policy"), data


def get(path):
    return req("GET", path)[3]


def post(path, form):
    """POST a form as a browser does, following a 303: (status, location, the page shown after it)."""
    st, loc, _, page = req("POST", path, {"csrf": "dev", **form})
    if st == 303 and loc:
        page = get(loc)
    return st, loc or "", page


def flash(page):
    """The message the page shows for the last action (manual 1.8.6.3), '' when none."""
    m = re.search(r'<p class="flash (ok|bad)" role="(?:status|alert)">(.*?)</p>', page, re.S)
    return (m.group(1) + ": " + m.group(2).replace("&#39;", "'")) if m else ""



def change_ids(page):
    """The ids of the changes a Review lists, in order."""
    return re.findall(r'action="/changes/[a-z]+/drop">.*?name="id" value="([^"]+)"', page, re.S)


def nav(page):
    """The navigation's entries and their links, read from the page."""
    side = page.split('<nav class="side"', 1)[1].split("</nav>", 1)[0] if '<nav class="side"' in page else ""
    return re.findall(r'<li class="entry[^"]*"><a href="([^"]+)"[^>]*>(?:<svg.*?</svg>)?([^<]+)', side)


@contextlib.contextmanager
def serve(bundle=None):
    global PORT
    PORT += 1
    args = [sys.executable, os.path.join(UX_WEB, "devserver.py"), "--port", str(PORT)]
    proc = subprocess.Popen(args + (["--as", bundle] if bundle else []), stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    try:
        end = time.time() + START_WAIT
        while True:
            try:
                req("GET", "/static/app.css")
                break
            except OSError:
                if proc.poll() is not None or time.time() >= end:
                    proc.terminate()
                    said = proc.communicate(timeout=5)[0]
                    raise SystemExit(f"the dev server did not answer on {PORT} within {START_WAIT} s "
                                     f"(exit {proc.returncode}); it said: {said[-1500:]}") from None
                time.sleep(0.1)
        yield
    finally:
        proc.terminate()
        proc.wait(timeout=5)


PAGES = ["/", "/overview/doctor", "/overview/updates", "/audit", "/dns/zones", "/dns-filter", "/kea", "/pki",
         "/pki/acme", "/directory", "/directory/people", "/directory/groups", "/directory/computers", "/directory/policies",
         "/directory/policies/gpo", "/directory/policies/sudo",
         "/8021x", "/8021x/decisions", "/8021x/guides", "/8021x/devices", "/8021x/roles", "/secrets", "/secrets/unlock",
         "/secrets/disk", "/settings", "/settings/sign-in", "/account", "/account/groups", "/apps"]
# 1.8.6.4's moved addresses -> where each answers now
MOVED = {"/bind9": "/dns/zones", "/bind9?zone=iot.home.arpa&msg=x": "/dns/zones?zone=iot.home.arpa",
         "/bind9?view=tsig": "/dns/zones?view=tsig", "/stepca": "/pki", "/stepca?view=sign": "/pki?view=sign",
         "/stepca?view=acme": "/pki/acme", "/openbao": "/secrets", "/openbao?view=unlock": "/secrets/unlock",
         "/openbao?view=disk&err=hello": "/secrets/disk", "/freeradius": "/8021x",
         "/freeradius?view=windows": "/8021x/guides?view=windows", "/security": "/settings/sign-in",
         "/directory?view=devices": "/8021x/devices", "/directory?view=nonsense": "/directory",
         "/directory?view=device&name=jims-laptop": "/8021x/devices/jims-laptop",
         "/directory?view=roles": "/8021x/roles", "/directory?view=role&name=iot": "/8021x/roles/iot",
         "/directory?view=people": "/directory/people", "/directory?view=domain": "/directory/policies",
         "/directory?view=machines": "/directory/computers", "/directory/machines": "/directory/computers", "/directory?view=gpo&match=ex": "/directory/policies/gpo?match=ex",
         "/directory/domain": "/directory/policies", "/directory/gpo?match=ex": "/directory/policies/gpo?match=ex",
         "/directory/devices/jims-laptop": "/8021x/devices/jims-laptop", "/directory/roles/iot": "/8021x/roles/iot"}
# each bundle's navigation entries (1.8.2.1.1's bundles against 1.8.6.4's table), written out as the oracle
ENTRIES = {
    "admin": ["Overview", "My account", "DNS", "Networks", "PKI", "Directory", "802.1X", "Web server", "Secrets", "Settings"],
    "fabric-auditor": ["Overview", "My account", "DNS", "Networks", "PKI", "Directory", "802.1X", "Web server", "Secrets"],
    "fabric-network-operator": ["Overview", "My account", "DNS", "Networks", "PKI", "Secrets"],
    "fabric-equipment-operator": ["Overview", "My account", "DNS", "PKI", "Directory", "802.1X"],
    "fabric-pki-operator": ["Overview", "My account", "PKI", "802.1X"],
    "fabric-helpdesk": ["Overview", "My account", "DNS", "PKI", "Directory", "802.1X"],
    "none": ["My account"],                    # a person of the domain with no fabric role (2.1.8.11)
}

with serve():
    st, _, csp, page = req("GET", "/")
    # covers: web:get.home +
    check("Overview · Health renders with the DEV PREVIEW banner, in the frame (top bar, navigation)",
          st == 200 and "DEV PREVIEW" in page and "services healthy" in page and 'class="topbar"' in page
          and '<nav class="side"' in page and "pi-core · home.arpa" in page)
    check("strict Content-Security-Policy, like production: scripts from the console itself only, none in this page",
          csp and "default-src 'none'" in csp and "script-src 'self'" in csp and "unsafe" not in csp
          and "<script" not in page, csp)
    bad = [(p, s) for p, s in ((p, req("GET", p)[0]) for p in PAGES) if s != 200]
    check(f"every page of the navigation renders ({len(PAGES)})", not bad, bad)
    check("no page carries an inline script or style (the strict CSP; pages work with JavaScript off)",
          not [p for p in PAGES if re.search(r"<script|style=|\son[a-z]+=", get(p))])
    check("...and with a session to end, a page's only script is the console's one file (2.1.8.71), never inline",
          not [p for p in PAGES if re.findall(r"<script[^>]*>[^<]*", get(p + "?session=900"))
               != ['<script src="/static/session.js" defer>']
               or re.search(r"style=|\son[a-z]+=", get(p + "?session=900"))])
    detail = PAGES + ["/8021x/devices/jims-laptop", "/8021x/roles/iot", "/secrets/secrets", "/dns/zones?view=tsig",
                      "/dns/zones?view=links", "/directory/people/jim", "/directory/people/lee", "/directory/people/_new",
                      "/directory/groups/lab-users", "/directory/groups/directory-admins", "/directory/groups/_new"]
    unlabelled = {p: n for p in detail if (n := len(re.findall(r'<span class="light [a-z]*"(?! role="img" '
                                                                   r'aria-label="[^"]+")', get(p))))}
    check("every status light says what it means (role=img, aria-label: never colour alone, 1.8.6.3)",
          not unlabelled, unlabelled)
    cells = re.findall(r"<td( [^>]*)?>", get("/8021x/devices") + get("/kea") + get("/directory/people"))
    check("a list's cells carry their column's name (data-label) for the cards a list folds into on a phone",
          cells and sum("data-label=" in (c or "") for c in cells) >= len(cells) * 0.6, cells[:12])
    page = get("/dns/zones")
    check("the navigation: every entry for the admin, the page shown's entry open with its pages, marked current",
          [label for _, label in nav(page)] == ENTRIES["admin"]
          and '<a href="/dns/zones" class="active" aria-current="page">Zones</a>' in page
          and '<a href="/dns-filter">DNS filter</a>' in page and 'href="/pki/acme"' not in page, nav(page))
    check("narrow screens: the navigation folds behind a Menu button, a checkbox and its label (CSS only)",
          'id="navtoggle"' in page and '<label for="navtoggle" class="navbutton">Menu</label>' in page
          and ".navtoggle:checked~.frame .side{display:block}" in get("/static/app.css"))
    check("the person's menu: sign out (a form, POST with CSRF)", '<details class="usermenu"><summary>dev</summary>'
          in page and 'action="/logout"' in page)
    wrong = {}
    for old, new in MOVED.items():
        st, loc, _, _ = req("GET", old)
        if st != 303 or loc != new:
            wrong[old] = (st, loc)
    check(f"every old address answers with a redirect to its new one ({len(MOVED)}; msg and err dropped)", not wrong,
          wrong)
    # covers: web:get.home -
    check("an unknown page is 404", req("GET", "/nowhere")[0] == 404)

    # one site per console (manual 1.8.6.14, 2.1.8.68): no site selector, and no view of another site
    page = get("/dns/zones")
    check("one site: no site selector in the top bar, the install's name says which",
          "sitepick" not in page and 'href="/sites/' not in page and 'class="install"' in page, page[:3000])
    for path in ("/sites/lab", "/sites/lan", "/sites/ghost", "/federation", "/directory/sites", "/directory/sites/lan",
                 "/networks?site=lab", "/networks/rules?site=lab", "/networks/export?site=lab",
                 "/networks/options?site=lab"):
        st, loc, _, page = req("GET", path)
        check(f"refused: {path} is not in this console (404, saying so; no redirect)",
              st == 404 and not loc and "This console shows only this site" in page, (st, loc))
    for path in ("/networks?site=lan", "/networks?site=LAN", "/networks/rules?site=lan", "/networks/options?site=lan"):
        check(f"...{path}, naming this site, still answers (old links keep working)", req("GET", path)[0] == 200)

    page = get("/8021x")
    check("802.1X → RADIUS clients: server, clients and group mappings linked to their pages, the client without "
          "Message-Authenticator lit as relaxed (2.1.8.20), the add pages in the actions bar, no form on the list; no "
          "decisions here", "radius.home.arpa" in page and 'href="/8021x/clients/switch1"' in page
          and 'href="/8021x/people/staff"' in page and "relaxed: Message-Authenticator not required" in page
          and 'href="/8021x/clients/_new"' in page and 'href="/8021x/people/_new"' in page
          and 'method="post"' not in page.split("<main", 1)[1] and "Recent decisions" not in page.split("<main>")[1],
          page[-3000:])
    page = get("/8021x/clients/ap-hall")
    check("a RADIUS client's page: its address, the relaxation said on it, New secret and Remove as their own forms",
          "Security relaxed" in page and "192.168.1.4" in page
          and 'action="/freeradius/clients/ap-hall/rotate"' in page and 'action="/freeradius/clients/ap-hall/delete"'
          in page, page[-3000:])
    check("pages for a client or a mapping that is not there answer 404 (2.1.8.16)",
          [req("GET", p)[0] for p in ("/8021x/clients/nope", "/8021x/people/nope", "/8021x/clients/a/b")]
          == [404, 404, 404])
    page = get("/8021x/clients/_new")
    check("Add RADIUS client: its own page, done at once since it carries the secret (2.1.8.17)",
          'action="/freeradius/clients"' in page and "Done at once" in page)
    st, _, page = post("/freeradius/clients", {"name": "switch2", "address": "192.168.1.9",
                                               "message_authenticator": "1"})
    check("802.1X: add client -> secret shown once, then listed, nothing pending", st == 200
          and "shown only now" in page and "switch2" in get("/8021x") and "change pending" not in get("/8021x"), st)
    st, loc, page = post("/freeradius/clients/switch2/delete", {})
    check("Remove RADIUS client: held on RADIUS clients until its Apply", loc == "/8021x"
          and "Remove RADIUS client switch2" in flash(page) and 'href="/8021x/clients/switch2"' in page,
          (loc, flash(page)))
    post("/changes/radius/apply", {})
    check("...applied: the client is gone", 'href="/8021x/clients/switch2"' not in get("/8021x"))
    post("/freeradius/clients/ghost/delete", {})
    st, loc, page = post("/changes/radius/apply", {})
    check("removing a client that is not there is refused at Apply, named", "no RADIUS client ghost" in page,
          page[-1500:])
    post("/changes/radius/discard", {})
    page = get("/8021x/decisions")
    check("802.1X → Recent decisions: accepted and refused, a person's login", "jims-laptop" in page
          and "device disabled" in page and "alice" in page)
    page = get("/8021x/guides?view=switches")
    check("802.1X → Setup guides: Connect a switch — this server's IP, ports, UniFi steps, keep uplinks open",
          "192.168.1.2" in page and "1812" in page and "UniFi" in page and "Force Authorized" in page
          and 'class="section active"' in page)
    page = get("/8021x/guides?view=windows")
    check("802.1X → Setup guides: Connect Windows — both scripts downloadable, groups listed plainly",
          'download="fabric-8021x-tls.ps1"' in page and 'download="fabric-8021x-ttls.ps1"' in page
          and "&lt;/code&gt;" not in page and "<code>staff</code>" in page)
    page = get("/8021x/people/_new")
    check("Map a group: its own page", 'action="/freeradius/people"' in page)
    st, loc, page = post("/freeradius/people", {"group": "contractors", "vlan": "70"})
    check("802.1X: map a group -> held on RADIUS clients, the message from the result (not the address)",
          st == 303 and loc == "/8021x" and "Let members of contractors join by password" in flash(page), loc)
    check("the message shows once: the next page has none", flash(get("/8021x")) == "")
    post("/changes/radius/apply", {})
    page = get("/8021x/people/contractors")
    check("...applied: the mapping's page, its VLAN, Unmap as its own form", "70" in page
          and 'action="/freeradius/people/contractors/delete"' in page, page[-2000:])
    st, loc, page = post("/freeradius/people/contractors/delete", {})
    check("Unmap: held", "Stop members of contractors joining by password" in flash(page), flash(page))
    post("/changes/radius/apply", {})
    check("...applied: unmapped", req("GET", "/8021x/people/contractors")[0] == 404)
    page = get("/kea")
    check("Networks · Kea: subnets, reservations, leases, reserve form", "192.168.1.0/24" in page and "printer" in page
          and "laptop1.dhcp.home.arpa" in page and 'action="/kea/reservations"' in page)
    check("DHCP named a preview until 0.8.0 (2.1.1.49, manual 1.10.3.9); no other page says so",
          "DHCP is a preview in this release" in page and "a preview in this release" not in get("/8021x"))
    st, loc, page = post("/kea/reservations", {"mac": "02:00:00:00:00:99", "ip": "192.168.1.30", "hostname": "nas"})
    check("Kea: reserve -> listed, said", st == 303 and loc == "/kea" and "192.168.1.30" in page
          and "Reserved 192.168.1.30" in flash(page), (st, loc, flash(page)))
    page = get("/kea?off=1")
    check("Kea: DHCP off shows how to turn it on (the preview's own switch)", 'action="/kea/on"' in page)
    page = get("/dns-filter")
    check("DNS filter: statistics, the most blocked names, its sections",
          "Last 24 hours" in page and "browser.events.data.msn.com" in page and "?view=querylog" in page)
    st, loc, page = post("/dns-filter/rules", {"kind": "block", "name": "www.wikipedia.org", "back": "querylog"})
    check("DNS filter: Block from the query log -> back there, where it was, waiting for Apply (not in the rules yet)",
          st == 303 and loc == "/dns-filter?view=querylog#querylog" and "Waiting for Apply" in flash(page)
          and "www.wikipedia.org" not in get("/dns-filter?view=rules"), (loc, flash(page)))
    st, loc, page = post("/changes/dns-filter/apply", {})
    check("DNS filter: the bar's Apply makes it -> listed in the rules",
          st == 303 and "www.wikipedia.org" in get("/dns-filter?view=rules"), (loc, flash(page)))
    # fabric's own queries (2.1.12.12): hidden by default, the box shows them and stays ticked
    hidden = get("/dns-filter?view=querylog")
    shown = get("/dns-filter?view=querylog&own=on")
    check("DNS filter: the query log hides fabric's own (the DC's lookup from 10.255.0.1) and says so",
          "_ldap._tcp.dc._msdcs.home.arpa" not in hidden and "www.roblox.com" in hidden
          and "fabric's own queries are hidden" in hidden and '<input type="checkbox" name="own">' in hidden)
    check("DNS filter: Show fabric's own queries ticked shows it, the box kept ticked, no note",
          "_ldap._tcp.dc._msdcs.home.arpa" in shown and '<input type="checkbox" name="own" checked>' in shown
          and "own queries are hidden" not in shown)
    check("DNS filter: a search whose own is not on or empty is refused, saying why",
          "Show fabric&#39;s own queries is on or off" in get("/dns-filter?view=querylog&own=maybe"))
    check("DNS filter: the overview states how many queries were fabric's own", "1310 of them fabric's own" in
          get("/dns-filter"))
    # the resolver's log read on a view and on a button (2.1.12.17): the sample log is 140 s old
    check("DNS filter: each line says what was answered: a block that answered SERVFAIL with its list, a failure, "
          "a name that does not exist",
          "answered SERVFAIL" in hidden and "failed</span> SERVFAIL" in hidden and "no such name" in hidden)
    st, loc, page = post("/dns-filter/collect", {"back": "querylog", "name": "example.com"})
    # covers: web:post.dns-filter.collect +
    check("DNS filter: Read the log now -> the query log's waiting view, the search kept; the page then shows the "
          "log as just read, without refreshing again",
          st == 303 and loc.startswith("/dns-filter?view=querylog&name=example.com&since=") and loc.endswith("&tries=1")
          and "as fabric read it at " in page and " s ago)" in page and "http-equiv" not in page
          and "Reading the resolver" not in page, (st, loc, page[page.find('id="log-read"'):][:500]))
    st, loc, page = post("/dns-filter/collect", {"back": "<script>"})
    check("DNS filter: Read the log now with a section that is not one goes to the query log, nothing else",
          st == 303 and loc.startswith("/dns-filter?view=querylog&since="), (st, loc))
    # the YouTube level applies only while safe search is on (2.1.12.13): disabled while off, kept across an off-save
    page = get("/dns-filter?view=settings")
    check("DNS filter: safe search off -> the YouTube select disabled, with its hint and a hidden copy",
          '<select name="youtube" disabled>' in page and "Used only while safe search is on." in page
          and '<input type="hidden" name="youtube" value="strict">' in page, page[:200])
    post("/dns-filter/safe-search", {"on": "on", "youtube": "strict", "back": "settings"})
    post("/changes/dns-filter/apply", {})
    page = get("/dns-filter?view=settings")
    check("DNS filter: safe search on -> the YouTube select enabled, no hidden copy",
          '<select name="youtube">' in page and 'type="hidden" name="youtube"' not in page)
    post("/dns-filter/safe-search", {"on": "on", "youtube": "moderate", "back": "settings"})
    post("/changes/dns-filter/apply", {})
    post("/dns-filter/safe-search", {"youtube": "moderate", "back": "settings"})   # off
    post("/changes/dns-filter/apply", {})
    page = get("/dns-filter?view=settings")
    check("DNS filter: turned off, the YouTube level chosen while on is kept (disabled, its hidden copy moderate)",
          '<input type="hidden" name="youtube" value="moderate">' in page
          and '<option value="moderate" selected>' in page[page.find('name="youtube"'):])
    post("/dns-filter/safe-search", {"youtube": "moderate", "back": "settings"})   # off again
    post("/changes/dns-filter/apply", {})
    check("DNS filter: saved again while off (the hidden copy sent), the YouTube level is still kept",
          '<input type="hidden" name="youtube" value="moderate">' in get("/dns-filter?view=settings"))
    # the tab's Apply (1.12.3.17): the lists are one form of real checkboxes; nothing changes until Apply changes
    def lists_form():
        """The lists page and its form as the browser holds it: the version, the lists shown, the boxes ticked."""
        page = get("/dns-filter?view=lists")
        boxes = re.findall(r'name="on-([0-9a-f]+)" aria-label="Use [^"]+"( checked)?>', page)
        version = re.search(r'name="version" value="([0-9a-f]*)"', page)
        shown = re.search(r'name="shown" value="([^"]*)"', page)
        return page, (version.group(1) if version else ""), (shown.group(1) if shown else ""), \
            {i for i, on in boxes if on}

    page, ver, shown, ticked = lists_form()
    hagezi = f"{48:012x}"                     # on the site, not ticked (the sample)
    check("DNS filter: the lists are one form of real checkboxes with one Apply changes, the page's version, no "
          "script and no per-tick form",
          'action="/dns-filter/lists/apply"' in page and len(ver) == 64 and hagezi in shown.split()
          and hagezi not in ticked and ticked and "<button>Apply changes</button>" in page and "<script" not in page
          and "/dns-filter/lists/set" not in page, (ver, shown, ticked))
    form = {"shown": shown, "version": ver, **{f"on-{i}": "on" for i in ticked | {hagezi}}}
    st, loc, page = post("/dns-filter/lists/apply?tight=1", form)      # the preview's AdGuard limit: 150 MiB
    check("DNS filter: ticks that together pass AdGuard Home's limit are refused at Apply, naming the list and the "
          "gap, the boxes kept as sent",
          st == 200 and "the ticked lists do not fit" in page and "HaGeZi" in flash(page) and "past its limit" in page
          and f'name="on-{hagezi}" aria-label="Use HaGeZi&#39;s Pro Blocklist" checked>' in page, (st, flash(page)))
    page, _, _, now = lists_form()
    check("DNS filter: ...and nothing changed or waits", now == ticked and "change pending" not in page
          and "Your ticks wait until you press Apply changes." in page, now)
    st, loc, page = post("/dns-filter/lists/apply", {**form, "version": "0" * 64})
    check("DNS filter: a page whose lists changed since is refused saying why, the lists shown as they are now",
          st == 200 and "changed since this page was shown" in page
          and f'name="on-{hagezi}" aria-label="Use HaGeZi&#39;s Pro Blocklist">' in page, (st, flash(page)))
    st, loc, page = post("/dns-filter/rules", {"kind": "allow", "name": "example.net"})
    page = get("/dns-filter?view=lists")
    check("DNS filter: a rule held: the bar says one change pending, the lists form that it waits too",
          "1 change pending" in page and "1 other change of this tab waits too" in page
          and "example.net" not in get("/dns-filter?view=rules"), page[page.find("applyline"):][:300])
    st, loc, page = post("/dns-filter/lists/apply", form)
    page_now, _, _, now = lists_form()
    check("DNS filter: one Apply changes makes the ticks and the rule waiting, back to the lists",
          st == 303 and loc.startswith("/dns-filter?view=lists") and loc.endswith("#lists")
          and "Applying 2 changes" in flash(page) and now == ticked | {hagezi}
          and "example.net" in get("/dns-filter?view=rules") and "change pending" not in page_now, (loc, flash(page)))
    st, loc, page = post("/dns-filter/lists/apply", {**form, "version": lists_form()[1]})
    check("DNS filter: Apply changes with no box changed and nothing waiting says so", st == 303
          and "Nothing to apply" in flash(page), flash(page))
    post("/dns-filter/rules", {"kind": "block", "name": "discard.example"})
    st, loc, page = post("/changes/dns-filter/discard", {})
    check("DNS filter: Discard drops what waits; nothing changed",
          "Discarded 1 pending change" in flash(page) and "discard.example" not in get("/dns-filter?view=rules"),
          flash(page))
    st, loc, page = post("/dns-filter/groups", {"name": "kids", "clients": "192.168.1.64/27 192.168.1.80"})
    check("DNS filter: a group's change comes back to its own card on Groups", loc == "/dns-filter?view=groups#group-kids"
          and 'id="group-kids"' in page, loc)
    post("/changes/dns-filter/discard", {})
    page = get("/dns/zones?zone=dynamic_zone_var")
    check("DNS · Zones shows records and the add form", "nas" in page and "192.168.1.10" in page)

    def dns_apply():
        """DNS' Apply (2.1.8.24) from its top bar: the Review after it."""
        return post("/changes/zones/apply", {})[2]

    st, loc, page = post("/bind9/zone/dynamic_zone_var/add", {"type": "A", "name": "preview", "value": "192.168.1.99"})
    check("adding a record: held for DNS' Apply (2.1.8.18), said on the zone's page, not there yet", st == 303
          and loc == "/dns/zones?zone=dynamic_zone_var" and "Waiting for Apply: Add A record preview to the site's zone"
          in flash(page) and "192.168.1.99" not in page and 'action="/changes/zones/apply"' in page,
          (loc, flash(page)))
    main = page.split("<main", 1)[1]
    table = main.split('<table class="list')[1].split("</table>")[0]
    check("DNS · Zones in the pattern: the records listed with no form in a cell, Add zone in the actions bar, no "
          "whole-install Apply", 'method="post"' not in table and 'class="actions"' in main
          and 'href="/dns/zones?view=new"' in main and 'action="/apply"' not in page, table[:800])
    review = get("/changes/zones")
    check("DNS' Review: the change, and what its Apply does after it (BIND alone and the landing page)",
          "Add A record preview" in review and "192.168.1.99" in review and "target: </span>" not in review,
          review.split("<main", 1)[1][:2000])   # an empty field is not listed
    check("DNS' Review says up front that its Apply issues no certificate, and where a full apply is needed "
          "(2.1.8.29)", "it issues no certificate" in review and "sudo fabricctl --apply" in review)
    page = dns_apply()
    check("...applied: done, the record served (in memory)", "done" in page
          and "192.168.1.99" in get("/dns/zones?zone=dynamic_zone_var"), page.split("<main", 1)[1][:2000])
    check("...its publish row says the landing page's certificate waits for a full apply (the agent's words, 2.1.8.29)",
          "done — the landing page&#39;s certificate" in page and "issues it again" in page,
          page.split("<main", 1)[1][:2000])
    page = get("/dns/zones?zone=dynamic_zone_var")
    idx = re.search(r'aria-label="Edit preview A"', page) and re.search(r'form="del-A-(\d+)" aria-label="Delete preview A"',
                                                                        page)
    n = idx.group(1) if idx else "-1"
    page = get(f"/dns/zones?zone=dynamic_zone_var&edit=A-{n}")
    check("the pencil opens the row in place: name and value as inputs, Save, Cancel; the add row stays last",
          'form="rec-edit" name="value" value="192.168.1.99"' in page and 'name="old_name" value="preview"' in page
          and '<button form="rec-edit">Save</button>' in page and ">Cancel</a>" in page
          and 'class="addrow"' in page, page.split("<main", 1)[1][:2500])
    st, loc, page = post("/bind9/zone/dynamic_zone_var/update", {"type": "A", "index": n, "old_name": "preview",
                                                                 "name": "preview2", "value": "192.168.1.98"})
    check("Edit: held, naming the record, its new name and value", "Waiting for Apply: Change A record preview in the "
          "site's zone to preview2: 192.168.1.98" in flash(page), flash(page))
    dns_apply()
    page = get("/dns/zones?zone=dynamic_zone_var")
    check("...applied: the record changed where it stands, the old gone", "192.168.1.98" in page
          and "192.168.1.99" not in page and ">preview2<" in page, page.split("<main", 1)[1][:2500])
    for form, why in (({"type": "A", "index": n, "old_name": "nope", "name": "x", "value": "192.168.1.5"},
                       "record changed"),
                      ({"type": "A", "index": n, "old_name": "preview2", "name": "preview2", "value": "192.168.1.98"},
                       "nothing to change")):
        post("/bind9/zone/dynamic_zone_var/update", form)
        page = dns_apply()
        check(f"Edit refused at Apply ({why}), the record kept", why in page
              and "192.168.1.98" in get("/dns/zones?zone=dynamic_zone_var"), page.split("<main", 1)[1][:1500])
        post("/changes/zones/discard", {})
    st, loc, page = post("/bind9/zone/dynamic_zone_var/update", {"type": "A", "index": "x"})
    check("Edit without a record: refused at once, nothing held", "pick a record to change" in flash(page)
          and "change pending" not in page, flash(page))
    page = get("/dns/zones?zone=dynamic_zone_var")
    check("split DNS by zone (2.1.4.18): the site's zone answers every network, never mapped; an All networks tab and "
          "+ Split; no Subnets column", "every network</span>" in page and "split it instead" in page
          and 'action="/bind9/zone/dynamic_zone_var/networks"' not in page and ">All networks <" in page
          and "split=new" in page and "<th>Subnets</th>" not in page, page.split("<main", 1)[1][:2500])
    page = get("/dns/zones?zone=iot.home.arpa")
    check("a zone's page says every network is the site's defined ones, not every address",
          "not every address" in get("/dns/zones?zone=iot.home.arpa"))
    check("another zone: its Networks row, every network ticked, a box per network offered",
          'action="/bind9/zone/iot.home.arpa/networks"' in page and 'name="nw_all" value="all" checked' in page
          and 'name="nw_3" value="10.1.20.0/24"> 10.1.20.0/24 (iot)' in page, page.split("<main", 1)[1][:2500])
    # covers: web:post.bind9.zone.*.networks agent:post.zones.*.networks +
    st, loc, page = post("/bind9/zone/iot.home.arpa/networks", {"nw_3": "10.1.20.0/24"})
    check("a zone mapped to one network: held, saying so", "Waiting for Apply: Answer iot.home.arpa to 10.1.20.0/24"
          in flash(page), flash(page))
    dns_apply()
    page = get("/dns/zones?zone=iot.home.arpa")
    check("...applied: only that network ticked", 'name="nw_3" value="10.1.20.0/24" checked' in page
          and 'name="nw_all" value="all">' in page, page.split("<main", 1)[1][:2500])
    # covers: web:post.bind9.zone.*.networks agent:post.zones.*.networks -
    for form, why in (({}, "pick at least one network"),
                      ({"nw_all": "all", "nw_1": "192.168.1.0/24"}, "pick it alone"),
                      ({"nw_9": "10.9.9.0/24"}, "10.9.9.0/24 is neither the host")):
        post("/bind9/zone/iot.home.arpa/networks", form)
        page = dns_apply()
        check(f"negative: a zone's networks refused at Apply ({why}), saying why, nothing changed",
              (why in page or why.replace("'", "&#39;") in page)
              and 'name="nw_3" value="10.1.20.0/24" checked' in get("/dns/zones?zone=iot.home.arpa"),
              page.split("<main", 1)[1][:1500])
        post("/changes/zones/discard", {})
    post("/bind9/zone/dynamic_zone_var/networks", {"nw_3": "10.1.20.0/24"})
    page = dns_apply()
    check("negative: the site's own domain mapped: refused at Apply, saying to split it", "never mapped" in page,
          page.split("<main", 1)[1][:1500])
    post("/changes/zones/discard", {})
    post("/bind9/zone/iot.home.arpa/networks", {"nw_all": "all"})
    dns_apply()
    page = get("/dns/zones?zone=dynamic_zone_var&split=new")
    check("+ Split: a box per network offered, never every network", 'action="/bind9/zone/dynamic_zone_var/splits"'
          in page and 'name="sp_3" value="10.1.20.0/24"' in page and 'name="sp_all"' not in page,
          page.split("<main", 1)[1][:2500])
    # covers: web:post.bind9.zone.*.splits agent:post.zones.*.splits +
    st, loc, page = post("/bind9/zone/dynamic_zone_var/splits", {"sp_3": "10.1.20.0/24"})
    check("a split for 10.1.20.0/24: held, saying it copies All networks", "Waiting for Apply: Add a split for "
          "10.1.20.0/24 to the site's zone, a copy of its All networks records" in flash(page), flash(page))
    dns_apply()
    page = get("/dns/zones?zone=dynamic_zone_var&split=0")
    tab = page.split('<table class="records"', 1)[-1].split('</table>', 1)[0]
    check("...applied: its tab, its networks, the All networks records less fabric's own", "10.1.20.0/24 <span"
          in page and ">nas<" in tab and "provided by fabric" not in tab and 'name="split" value="0"' in page,
          page.split("<main", 1)[1][:3000])
    # covers: web:post.bind9.zone.*.splits agent:post.zones.*.splits -
    for form, why in (({}, "pick at least one network"), ({"sp_3": "10.1.20.0/24"}, "already in another split")):
        post("/bind9/zone/dynamic_zone_var/splits", form)
        page = dns_apply()
        check(f"negative: a split refused at Apply ({why}), saying why, nothing added", why in page
              and "split=1" not in get("/dns/zones?zone=dynamic_zone_var"), page.split("<main", 1)[1][:1500])
        post("/changes/zones/discard", {})
    st, loc, page = post("/bind9/zone/dynamic_zone_var/add", {"type": "A", "name": "cam", "value": "10.1.20.30",
                                                              "split": "0"})
    check("a record added in the split's tab: held, back on the tab", loc.endswith("&split=0")
          and "Add A record cam" in flash(page), (loc, flash(page)))
    dns_apply()
    split_page, all_page = get("/dns/zones?zone=dynamic_zone_var&split=0"), get("/dns/zones?zone=dynamic_zone_var")
    check("...applied: in the split's tab, its PTR this split's only, and not in All networks", ">cam<" in split_page
          and "this split only" in split_page and ">cam<" not in all_page, split_page.split("<main", 1)[1][:2000])
    post("/bind9/zone/dynamic_zone_var/add", {"type": "CNAME", "name": "ca", "value": "elsewhere", "split": "0"})
    page = dns_apply()
    check("negative: one of fabric's own names in a split: refused at Apply, saying it answers in every tab",
          "answers in every tab" in page, page.split("<main", 1)[1][:1500])
    post("/changes/zones/discard", {})
    # covers: web:post.bind9.zone.*.splits.update agent:post.zones.*.splits.update +
    st, loc, page = post("/bind9/zone/dynamic_zone_var/splits/update", {"split": "0", "old": "10.1.20.0/24",
                                                                        "sp_3": "10.1.20.0/24", "sp_4": "10.1.30.0/24"})
    check("a split's networks changed: held, saying from and to", "Change the split for 10.1.20.0/24 in the site's "
          "zone to 10.1.20.0/24, 10.1.30.0/24" in flash(page), flash(page))
    dns_apply()
    check("...applied: its tab names both", "10.1.20.0/24, 10.1.30.0/24 <span" in get("/dns/zones?zone="
                                                                                       "dynamic_zone_var"))
    # covers: web:post.bind9.zone.*.splits.update agent:post.zones.*.splits.update -
    post("/bind9/zone/dynamic_zone_var/splits/update", {"split": "0", "old": "10.1.20.0/24", "sp_3": "10.1.20.0/24"})
    page = dns_apply()
    check("negative: a stale split (its networks changed since shown): refused at Apply", "the split changed since it "
          "was shown" in page, page.split("<main", 1)[1][:1500])
    post("/changes/zones/discard", {})
    # covers: web:post.bind9.zone.*.splits.delete agent:post.zones.*.splits.delete -
    st, loc, page = post("/bind9/zone/dynamic_zone_var/splits/delete", {"split": "x"})
    check("negative: Remove split without a split: refused at once, nothing held", "pick a split" in flash(page)
          and "change pending" not in page, flash(page))
    # covers: web:post.bind9.zone.*.splits.delete agent:post.zones.*.splits.delete +
    st, loc, page = post("/bind9/zone/dynamic_zone_var/splits/delete", {"split": "0",
                                                                        "old": "10.1.20.0/24,10.1.30.0/24"})
    check("Remove split: held, naming its networks", "Remove the split for 10.1.20.0/24, 10.1.30.0/24 from the site's "
          "zone" in flash(page), flash(page))
    dns_apply()
    page = get("/dns/zones?zone=dynamic_zone_var")
    check("...applied: the tab is gone, cam with it", "split=0" not in page and ">cam<" not in page,
          page.split("<main", 1)[1][:2000])
    st, loc, page = post("/bind9/zone/dynamic_zone_var/delete", {"type": "A", "index": n, "name": "preview2"})
    check("Delete: the row's bin, held", "Waiting for Apply: Delete A record preview2"
          in flash(page) and "192.168.1.98" in page, flash(page))
    dns_apply()
    check("...applied: gone", "192.168.1.98" not in get("/dns/zones?zone=dynamic_zone_var"))
    st, loc, page = post("/bind9/zone/dynamic_zone_var/delete", {"record": ""})
    check("Delete refused without a record, saying why, nothing held", "pick a record" in flash(page)
          and "change pending" not in page, flash(page))
    page = get("/dns/zones?zone=dynamic_zone_var")
    row = page.split('<tr class="addrow">')[1].split("</tr>")[0]
    css = get("/static/app.css")
    check("the add row, last in the table: type, name, value; priority, weight, port only for MX/SRV; no landing-page "
          "fields; no Add record or Delete a record card (2.1.4.15)",
          'form="rec-add" name="value"' in row and "f-prio" in row and row.count("f-srv") == 2
          and 'name="ip"' not in row and 'name="link"' not in row and '<option value="SRV">' in row
          and 'tr.addrow:not(:has(option[value="SRV"]:checked)) .f-srv{display:none}' in css
          and "<h2>Add record</h2>" not in page and "<h2>Delete a record</h2>" not in page, row)
    post("/bind9/zone/dynamic_zone_var/add", {"type": "MX", "name": "@", "value": "mail2", "priority": "20"})
    dns_apply()
    page = get("/dns/zones?zone=dynamic_zone_var")
    check("record form: an MX record from value and priority", "10 mail" in page and "20 mail2" in page)
    post("/bind9/zone/dynamic_zone_var/add", {"type": "SRV", "name": "_sip._tcp", "value": "pbx", "priority": "0",
                                              "weight": "5"})
    page = dns_apply()
    check("record form refused at Apply: an SRV record without its port, saying why on the Review",
          "port must be a number" in page, page.split("<main", 1)[1][:2000])
    post("/changes/zones/discard", {})
    page = get("/dns/zones?zone=dynamic_zone_var")
    rows = page.split("<tr")
    ca_row = [row.split("</tr>")[0] for row in rows if ">ca " in row][0]
    info_rows = [r for r in (row.split("</tr>")[0] for row in rows) if ">info<" in r and "rowact" in r]
    check("fabric's own names marked 'provided by fabric' (with the setting), kept by fabric: no pencil or bin; the "
          "landing page's info is the admin's since 0.7.1 (2.1.4.6), with both",
          "provided by fabric" in ca_row and "cname_ca" in ca_row and "kept by fabric" in ca_row
          and "iconbtn" not in ca_row and info_rows and all("provided by fabric" not in r for r in info_rows)
          and all('aria-label="Delete info CNAME"' in r and 'aria-label="Edit info CNAME"' in r for r in info_rows),
          (info_rows, ca_row))
    post("/bind9/zone/dynamic_zone_var/delete", {"record": "CNAME|3|ca"})
    page = dns_apply()
    check("deleting fabric's own name (ca) is refused at Apply, naming its setting",
          "provided by fabric" in page and "cname_ca" in page and ">ca " in get("/dns/zones?zone=dynamic_zone_var"),
          page.split("<main", 1)[1][:2000])
    post("/changes/zones/discard", {})
    post("/bind9/zone/dynamic_zone_var/delete", {"record": "CNAME|10|info"})
    dns_apply()
    after = [r for r in (row.split("</tr>")[0] for row in get("/dns/zones?zone=dynamic_zone_var").split("<tr"))
             if ">info<" in r and "rowact" in r]
    check("deleting an info record works (the admin's since 0.7.1)", len(after) == len(info_rows) - 1, after)
    page = get("/dns/zones?view=landing")
    check("Landing page section: what the page is, its links (label, address), the add form with the zone's records",
          "Landing page" in page and "fabric's start page" in page and "https://nas.home.arpa:5001/" in page
          and 'action="/bind9/landing/add"' in page and 'value="A|6|printer"' in page
          and 'action="/bind9/landing/remove"' in page
          and 'method="post"' not in page.split('<table class="list')[1].split("</table>")[0])
    st, loc, page = post("/bind9/landing/add", {"record": "A|6|printer", "link_label": "Printer", "link_port": "631",
                                                "link_path": "/"})
    check("link a record from the landing page: held for DNS' Apply (which writes the page, 2.1.8.24)",
          loc == "/dns/zones?view=landing" and "Waiting for Apply: Link printer from the landing page" in flash(page)
          and "https://printer.home.arpa:631/" not in page, (loc, flash(page)))
    dns_apply()
    check("...applied: listed with its port", "https://printer.home.arpa:631/" in get("/dns/zones?view=landing"))
    st, loc, page = post("/bind9/landing/add", {"record": ""})
    check("link refused (pick a record), saying why, nothing held", "pick a record" in flash(page), flash(page))
    for form, why in (({"record": "A|6|printer", "link_port": "70000"}, "link port must be"),
                      ({"record": "MX|12|@"}, "only A, AAAA and CNAME"), ({"record": "A|5|nas"}, "record changed")):
        post("/bind9/landing/add", form)
        page = dns_apply()
        check(f"link refused at Apply ({why}), saying why on the Review", why in page,
              page.split("<main", 1)[1][:1500])
        post("/changes/zones/discard", {})
    post("/bind9/landing/remove", {"record": "A|6|printer"})
    dns_apply()
    check("stop linking a record -> gone from the landing page's list once applied",
          "printer.home.arpa:631" not in get("/dns/zones?view=landing"))
    page = get("/dns/zones?zone=dynamic_zone_var")
    check("DNS · Zones: no Remove on the site's own zone", "/bind9/zones/dynamic_zone_var/remove" not in page)
    page = get("/dns/zones?view=new")
    check("Add zone: its own page, with 'Hide the public name', said to wait for Apply",
          'action="/bind9/zones/new"' in page and 'name="hide_public"' in page and "Waits for" in page)
    page = get("/dns/zones?zone=iot.home.arpa")
    check("DNS · Zones: Remove zone on another zone, its record count shown, the name asked for again",
          'action="/bind9/zones/iot.home.arpa/remove"' in page and "3 record(s)" in page and 'name="confirm"' in page)
    st, loc, page = post("/bind9/zones/new", {"name": "Lab.LAN"})
    # covers: web:post.bind9.zones.new +
    check("New zone: held for DNS' Apply, back on Forward zones", loc == "/dns/zones"
          and "Waiting for Apply: Add zone Lab.LAN" in flash(page), (loc, flash(page)))
    post("/bind9/zone/lab.lan/add", {"type": "A", "name": "www", "value": "192.168.1.77"})
    page = dns_apply()
    check("...a new zone and its first record in one Apply: added (normalised), the record in it",
          "done" in page and "192.168.1.77" in get("/dns/zones?zone=lab.lan"), page.split("<main", 1)[1][:2000])
    for form, why in (({"name": "nodots"}, "two labels"), ({"name": "lab.lan"}, "already a zone"),
                      ({"name": "shop.example.com"}, "Hide the public name")):
        post("/bind9/zones/new", form)
        page = dns_apply()
        # covers: web:post.bind9.zones.new -
        check(f"New zone refused at Apply ({why}), saying why", why in page, page.split("<main", 1)[1][:1500])
        post("/changes/zones/discard", {})
    post("/bind9/zones/new", {"name": "shop.example.com", "hide_public": "on"})
    dns_apply()
    check("New zone: a public name with the tick is added", "shop.example.com" in get("/dns/zones"))
    # ---- linked zones (1.4.1.14): the table, each change held, fabriclib's own refusals said at once
    page = get("/dns/zones?view=links")
    check("Linked zones: a section of its own, each link with its servers, port and who resolves it",
          '<a href="/dns/zones?view=links" class="section active"' in page
          and "192.168.1.60" in page and "everyone, through <code>home.arpa</code>" in page and "5353" in page
          and "this fabric's clients only" in page and "port 53 only" in page
          and 'action="/bind9/links/add"' in page, page[-3000:])
    st, loc, page = post("/bind9/links/add", {"zone": "Shed.Home.arpa", "addresses": "192.168.1.70 192.168.1.9", "port": ""})
    # covers: web:post.bind9.links.add +
    check("Linked zones: an add waits for Apply, back on the table", loc == "/dns/zones?view=links"
          and "Waiting for Apply: Link zone Shed.Home.arpa to 192.168.1.70 192.168.1.9" in flash(page), (loc, flash(page)))
    page = dns_apply()
    check("...applied: the Review says the resolver is reloaded and which server did not answer",
          "DNS filter&#39;s resolver" in page and "no answer from 192.168.1.9" in page
          and "shed.home.arpa" in get("/dns/zones?view=links"), page.split("<main", 1)[1][:2500])
    for form, why in (({"zone": "home.arpa", "addresses": "192.168.1.70"}, "own domain"),
                      ({"zone": "nodots", "addresses": "192.168.1.70"}, "two labels"),
                      ({"zone": "a.lan", "addresses": ""}, "give the address"),
                      ({"zone": "a.lan", "addresses": "10.255.0.30"}, "container network"),
                      ({"zone": "a.lan", "addresses": "192.168.1.70", "port": "0"}, "between 1 and 65535"),
                      ({"zone": "lab.home.arpa", "addresses": "192.168.1.70"}, "already linked"),
                      ({"zone": "shop.example.net", "addresses": "192.168.1.70"}, "Hide the public name")):
        st, loc, page = post("/bind9/links/add", form)
        # covers: web:post.bind9.links.add -
        check(f"Linked zones: an add refused at once ({why}), nothing held", flash(page).startswith("bad")
              and why in flash(page).replace("&#34;", '"') and not change_ids(page), flash(page))
    post("/bind9/links/add", {"zone": "shop.example.net", "addresses": "192.168.1.70", "hide_public": "on"})
    dns_apply()
    check("Linked zones: a public name with the tick is linked", "shop.example.net" in get("/dns/zones?view=links"))
    page = get("/dns/zones?view=links&edit=lab.home.arpa")
    check("Linked zones: the pencil opens the row with its values", 'value="192.168.1.60, 192.168.1.61"' in page
          and 'action="/bind9/links/lab.home.arpa/update"' in page)
    st, loc, page = post("/bind9/links/lab.home.arpa/update", {"addresses": "192.168.1.62", "port": "5353"})
    # covers: web:post.bind9.links.*.update +
    check("Linked zones: a change waits for Apply", "Change the linked zone lab.home.arpa to 192.168.1.62 port 5353"
          in flash(page), flash(page))
    dns_apply()
    check("...applied: its new server shown", "192.168.1.62" in get("/dns/zones?view=links"))
    for zone, form, why in (("lab.home.arpa", {"addresses": "192.168.1.62", "port": "5353"}, "nothing to change"),
                            ("ghost.lan", {"addresses": "192.168.1.62"}, "not a linked zone")):
        st, loc, page = post(f"/bind9/links/{zone}/update", form)
        # covers: web:post.bind9.links.*.update -
        check(f"Linked zones: a change refused ({why})", why in flash(page), flash(page))
    for zone in ("lab.home.arpa", "shed.home.arpa", "shop.example.net"):
        st, loc, page = post(f"/bind9/links/{zone}/delete", {})
    # covers: web:post.bind9.links.*.delete +
    check("Linked zones: a removal waits for Apply", "Remove the linked zone shop.example.net" in flash(page), flash(page))
    dns_apply()
    page = get("/dns/zones?view=links").split("<h2>Linked zones", 1)[1]
    check("...applied: gone from the table", "shop.example.net</td>" not in page and "shed.home.arpa" not in page
          and "cabin.test" in page)
    post("/bind9/links/ghost.lan/delete", {})
    page = dns_apply()
    # covers: web:post.bind9.links.*.delete -
    check("Linked zones: removing one that is not linked is refused, saying why", "is not a linked zone" in page,
          page.split("<main", 1)[1][:1500])
    post("/changes/zones/discard", {})
    check("Linked zones: another path there is not found", req("POST", "/bind9/links/a/b/c", {"csrf": "dev"})[0] == 404)
    post("/bind9/zones/lab.lan/remove", {"confirm": "lab.la"})
    page = dns_apply()
    # covers: web:post.bind9.zones.*.remove -
    check("Remove zone refused at Apply when the name is typed wrong", "type the zone&#39;s name" in page,
          page.split("<main", 1)[1][:1500])
    post("/changes/zones/discard", {})
    post("/bind9/zones/dynamic_zone_var/remove", {"confirm": "home.arpa"})
    page = dns_apply()
    check("Remove zone refused at Apply for the site's own zone", "cannot be removed" in page,
          page.split("<main", 1)[1][:1500])
    post("/changes/zones/discard", {})
    st, loc, page = post("/bind9/zones/lab.lan/remove", {"confirm": "lab.lan"})
    # covers: web:post.bind9.zones.*.remove +
    check("Remove zone: held, back on its page", loc == "/dns/zones?zone=lab.lan"
          and "Waiting for Apply: Remove zone lab.lan" in flash(page), (loc, flash(page)))
    dns_apply()
    check("...applied: the zone is gone", "zone=lab.lan" not in get("/dns/zones"))
    check("the whole-install Apply is gone from the console", req("POST", "/apply", {"csrf": "dev"})[0] == 404)
    page = get("/audit")
    check("Overview · Audit log shows the preview's actions", "DNS_ADD" in page and "in memory" in page
          and '<a href="/audit" class="active" aria-current="page">Audit log</a>' in page)
    page = get("/settings/sign-in")
    check("Settings · Sign-in security: each layer, its raises, a lowering shown with who did it, no lower button",
          'action="/security/raise"' in page and "lowered from any" in page
          and "fabricctl security lower" in page and "Lower</button>" not in page and "Turn off" not in page
          and 'href="/directory/kerberos"' in page)
    check("Sign-in security lists the relaxations that are on (2.1.8.20)", "Security relaxed on this host" in page
          and "signin_admin_second_factor: none" in page, page[:3000])
    page = get("/settings?step=signin")
    check("the wizard's sign-in step: the password policy and Kerberos left to their pages, linked (2.1.8.19)",
          'href="/directory/policies"' in page and 'href="/directory/kerberos"' in page
          and 'name="policy_minimum_length"' not in page and 'name="signin_kerberos"' not in page, page[-3000:])
    page = get("/settings")
    check("the wizard lists the relaxations that are on (2.1.8.20)", "Security relaxed on this host" in page
          and "signin_admin_second_factor: none" in page)
    check("Settings · Setup wizard: its first step, the console-only settings read only, its navigation page",
          "Optional parts" in page and "sudo fabricctl setup (a new install)" in page
          and '<a href="/settings" class="active" aria-current="page">Setup wizard</a>' in page, page[:2000])
    st, _, _, page = req("POST", "/settings/step", {"csrf": "dev", "go": "memory", "host_ram_capacity": "6"})
    check("the wizard's Next keeps what was typed", st == 200 and 'value="6"' in page and "today: 8" in page)
    st, _, _, page = req("POST", "/settings/plan", {"csrf": "dev", "host_ram_capacity": "6"})
    check("the wizard's plan: old -> new, the memory plan, what was ignored, Apply",
          st == 200 and "The memory plan" in page and 'action="/settings/apply"' in page)
    st, loc, page = post("/settings/apply", {"plan": "dev-plan"})
    check("the wizard's Apply: a job page saying what was applied", st == 303 and "Settings · apply" in page
          and "Applied (in memory)" in page, (st, loc))
    page = get("/settings/sign-in?signed_in=1&msg=evil")
    check("a step-up sign-in's note is the server's own text, never the query's",
          "Signed in again" in flash(page) and "evil" not in page)
    pages = [get(f"/pki?view={v}") for v in ("ca", "sign", "issue", "inspect", "convert", "issued")]
    check("every PKI · Certificates menu page renders, ACME not among its sub-menu", "Fabric Root CA" in pages[0]
          and "switch-core.home.arpa" in pages[5]
          and "ACME" not in pages[0].split('class="sections"')[1].split("</nav>")[0])
    # covers: web:post.stepca.issue +
    st, _, _, page = req("POST", "/stepca/issue", {"csrf": "dev", "cn": "x"})
    check("generate shows sample downloads and the one-time key warning",
          st == 200 and 'download="device.home.arpa.key"' in page and "only copy of the private key" in page)
    # covers: web:get.pki.issued.* web:get.pki.acme.* +-
    main = pages[5].split("<main", 1)[1]
    check("PKI · Issued: every certificate the console can revoke, each lit by its status, linked to its page, with "
          "Revoke in its row (2.1.5.13)",
          'href="/pki/issued/5A1C0E"' in main and 'class="light warn"' in main
          and 'href="/pki/issued/5A1C0E#revoke"' in main and "mgr.home.arpa" in main and "nas.home.arpa" in main,
          main[-2500:])
    check("...an 802.1X machine's certificate with its device and roles; fabric's own with the services using it",
          "device laptop-7 (laptops)" in main and "fabric&#39;s own" in main and "nginx" in main, main[-2500:])
    check("...filtered by where each came from, and Revoke a certificate not listed (serial or file)",
          'href="/pki?view=issued&amp;source=acme"' in main and 'action="/stepca/revoke/review"' in main
          and 'name="serial"' in main and 'name="cert_file"' in main, main[-2500:])
    acme_only = get("/pki?view=issued&source=acme").split("<main", 1)[1]
    check("the filter shows one source alone", "nas.home.arpa" in acme_only and "switch-core" not in acme_only)
    page = get("/pki/issued/5a1c0e")
    check("a certificate's page: its facts and Revoke as its own form: the reason, its name typed again, done at once",
          "switch-core.home.arpa" in page and "5A1C0E" in page and 'action="/stepca/revoke"' in page
          and "keyCompromise" in page and "Done at once" in page and "Type <code>switch-core.home.arpa</code>" in page
          and 'name="confirm"' in page, page[-2500:])
    page = get("/pki/issued/4E91C2A7")
    check("fabric's own certificate's page says a new one is issued and put in use first (1.5.1.9.4)",
          "mgr.home.arpa" in page and "first issues a new one" in page and 'action="/stepca/revoke"' in page)
    check("pages for a certificate or an ACME machine that is not there answer 404 (2.1.8.16)",
          [req("GET", p)[0] for p in ("/pki/issued/nope", "/pki/acme/nope", "/pki/issued/a/b")] == [404, 404, 404])
    # covers: web:post.stepca.revoke +-
    st, loc, page = post("/stepca/revoke", {"target": "5a1c0e", "reason": "keyCompromise", "confirm": "switch"})
    check("negative: Revoke with the name not typed again: refused, said on its page, still valid",
          loc == "/pki/issued/5a1c0e" and "to confirm" in flash(page) and 'action="/stepca/revoke"' in page,
          (loc, flash(page)))
    st, loc, page = post("/stepca/revoke", {"target": "5a1c0e", "reason": "keyCompromise",
                                            "confirm": "switch-core.home.arpa"})
    check("Revoke certificate: done at once (2.1.8.23), back on its page: revoked, no Revoke form, nothing pending",
          st == 303 and loc == "/pki/issued/5a1c0e" and "Revoked CN=switch-core.home.arpa (keyCompromise)" in flash(page)
          and "revoked" in page and 'action="/stepca/revoke"' not in page and "change pending" not in page,
          (loc, flash(page)))
    st, loc, page = post("/stepca/revoke", {"target": "5a1c0e", "reason": "superseded",
                                            "confirm": "switch-core.home.arpa"})
    check("negative: revoking a certificate revoked already is refused, said on its page", loc == "/pki/issued/5a1c0e"
          and "already revoked" in flash(page), (loc, flash(page)))
    st, loc, page = post("/stepca/revoke", {"target": "4E91C2A7", "reason": "superseded", "confirm": "mgr.home.arpa"})
    check("fabric's own certificate revoked: the page says a new one was issued first and is in use (nginx)",
          "A new certificate was issued first and is in use (nginx)" in flash(page), flash(page))
    # covers: web:post.stepca.revoke.review +-
    st, _, _, page = req("POST", "/stepca/revoke/review", {"csrf": "dev", "serial": "61:D0:E3"})
    check("Revoke a certificate not listed, by serial: its confirmation (the certificate's page, Type its name)",
          st == 200 and "nas.home.arpa" in page and "Type <code>nas.home.arpa</code>" in page, (st, page[-1500:]))
    st, _, _, page = req("POST", "/stepca/revoke/review", {"csrf": "dev", "serial": "0BADBAD0"})
    check("negative: a serial this CA never signed: refused on Issued (400), saying why",
          st == 400 and "signed no certificate" in page and 'action="/stepca/revoke/review"' in page, (st, page[:400]))
    # covers: web:get.pki.lifetimes +
    page = get("/pki/lifetimes")
    check("PKI · Lifetimes (2.1.5.14): each lifetime and renew at, the next renewals, the ACME client's setting",
          'action="/stepca/lifetimes"' in page and 'name="service_days" inputmode="numeric" pattern="[0-9]+" value="47"'
          in page and 'name="acme_days"' in page and "renew_before_expiry = 16 days" in page and "2026-12-14" in page
          and "3285 days" in page, page[-2500:])
    # covers: web:post.stepca.lifetimes +-
    st, loc, page = post("/stepca/lifetimes", {"service_days": "1", "renew_after_days": "1"})
    check("negative: a lifetime with no renewal run left: refused when held, said, nothing pending",
          loc == "/pki/lifetimes" and "at least 2 days" in flash(page) and "change pending" not in page,
          (loc, flash(page)))
    st, loc, page = post("/stepca/lifetimes", {"service_days": "47", "was_service_days": "47"})
    check("negative: nothing changed from the values shown: said, nothing held", loc == "/pki/lifetimes"
          and "Nothing changed" in flash(page) and "change pending" not in page, (loc, flash(page)))
    st, loc, page = post("/stepca/lifetimes", {"service_days": "60", "renew_after_days": "40",
                                               "was_service_days": "47", "was_renew_after_days": "30",
                                               "acme_days": "47", "was_acme_days": "47"})
    check("a change: held for PKI's Apply (1.5.1.10.3), naming only what changed, the top bar's Apply on the page",
          loc == "/pki/lifetimes" and "Waiting for Apply: Set certificate lifetimes: service days 60, renew after days 40 (" in flash(page)
          and 'action="/changes/pki/apply"' in page and 'value="47"' in page, (loc, flash(page)))
    st, loc, page = post("/changes/pki/apply", {})
    page = get("/pki/lifetimes")
    check("PKI's Apply: the new lifetime in force, each certificate's next renewal moved (renew at 40)",
          'name="service_days" inputmode="numeric" pattern="[0-9]+" value="60"' in page and "2026-12-24" in page,
          (st, loc))
    page = get("/")
    tiles = page.split("<section class=\"tiles\">")[1].split("</section>")[0]
    check("Health: one status light per service, each linked to its page", tiles.count('class="light ok"') == 9
          and "pill" not in tiles and 'href="/dns/zones"' in tiles and 'href="/secrets"' in tiles)
    page = get("/overview/doctor")
    check("Overview · Doctor: the Run doctor button", 'action="/overview/doctor"' in page)
    page = get("/overview/updates")
    check("Overview · Updates: the update and roll-back forms",
          'action="/overview/images/postgres/update"' in page and 'action="/overview/images/nginx/rollback"' in page
          and 'action="/overview/images/nginx/update"' not in page)
    st, loc, page = post("/overview/doctor", {})
    check("run doctor -> its job page: each check with its result, Doctor marked in the navigation",
          loc.startswith("/jobs/") and "3 of 4 checks passed" in page and "a sample failure" in page
          and re.search(r"Started at \d{1,2} [A-Z][a-z]{2} 20\d\d, [\d:]{8} UTC; finished at \d", page)
          and '<a href="/overview/doctor" class="active"' in page, (st, loc))
    st, loc, page = post("/overview/images/postgres/update", {})
    check("update an image -> its job page says what moved", "updated postgres" in page, (st, loc))
    check("refused: a job that is not yours or does not exist", req("GET", "/jobs/no-such-job")[0] == 400)
    page = get("/pki/acme")
    check("PKI · ACME (2.1.5.8): the directory, the enrolled machines linked to their pages, the enroll form; no "
          "form in the list", "acme/acme/directory" in page and 'href="/pki/acme/acme-nas"' in page
          and "/bind9/tsig/acme-nas/delete" not in page and 'action="/stepca/acme/enroll"' in page)
    page = get("/pki/acme/acme-nas")
    check("an enrolled machine's page: its key and Withdraw", "nas.home.arpa" in page
          and 'action="/bind9/tsig/acme-nas/delete"' in page)
    st, _, _, page = req("POST", "/stepca/acme/enroll", {"csrf": "dev", "host": "printer", "domain": "home.arpa"})
    check("enroll a machine for DNS-01 -> its key, shown once", st == 200 and "acme-printer" in page)
    page = get("/")
    check("Health lists the host changes: a declined one with what it leaves unmanaged",
          "Host changes" in page and "Host trust store" in page and "declined" in page
          and "does not trust fabric&#39;s CA" in page and "not asked" in page, page[-800:])
    page = get("/dns/zones?view=reverse")
    check("reverse zones generated from forward A/AAAA records",
          "1.168.192.in-addr.arpa" in page and "20.168.192.in-addr.arpa" in page
          and "cam-front.iot.home.arpa." in page and ".ip6.arpa" in page)
    check("public address listed without a reverse record", "203.0.113.7" in page and "public address" in page)
    check("forward records show their automatic PTR", "40.1.168.192.in-addr.arpa" in get("/dns/zones"))
    page = get("/dns/zones?view=tsig")
    check("TSIG view lists sample keys, each linked to its page, no form in the list", "npm-certbot" in page
          and "New TSIG key" in page and 'href="/dns/zones?view=key&amp;key=npm-certbot"' in page
          and 'method="post"' not in page.split('<table class="list')[1].split("</table>")[0])
    check("New TSIG key starts with its mode (2.1.4.12)", "view=newkey&amp;mode=acme" in page
          and "view=newkey&amp;mode=custom" in page and "ACME (DNS-01)" in page)
    page = get("/dns/zones?view=newkey&mode=acme&zone=home.arpa")
    check("ACME mode: the zone's records to tick, an address also with its aliases", 'name="rec_nas"' in page
          and 'name="ali_nas"' in page and 'value="acme"' in page)
    page = get("/dns/zones?view=key&key=npm-certbot")
    check("a TSIG key's page: Edit names, each name's Remove, a record with its aliases and the key's note (2.1.4.13)",
          "Edit names" in page and 'name="drop" value="nas"' in page and 'name="drop_with_aliases" value="fabric"' in page
          and "npm dropped" in page and 'action="/bind9/tsig/npm-certbot/update"' in page)
    page = get("/dns/zones?view=key&key=npm-certbot")
    check("a TSIG key's page: its facts, New secret and Remove as their own forms",
          "TSIG key npm-certbot" in page and 'action="/bind9/tsig/npm-certbot/rotate"' in page
          and 'action="/bind9/tsig/npm-certbot/delete"' in page)
    check("a TSIG key that is not there answers 404 (2.1.8.16)", req("GET", "/dns/zones?view=key&key=nope")[0] == 404)
    st, _, _, page = req("POST", "/bind9/tsig/create", {"csrf": "dev", "name": "preview-key", "zone": "home.arpa"})
    check("creating a TSIG key shows its secret and rfc2136.ini once, done at once: BIND has it (2.1.8.24)",
          st == 200 and "dns_rfc2136_name = preview-key" in page and 'class="secret"' in page
          and "BIND has the key now" in page and 'action="/apply"' not in page)
    st, loc, page = post("/bind9/tsig/preview-key/delete", {})
    check("removing a TSIG key: held for DNS' Apply, back on TSIG keys, said", loc == "/dns/zones?view=tsig"
          and "Waiting for Apply: Remove TSIG key preview-key" in flash(page) and "preview-key" in page,
          (loc, flash(page)))
    page = post("/changes/zones/apply", {})[2]
    check("...applied: gone", "preview-key" not in get("/dns/zones?view=tsig"))
    check("...a key's removal touches no name of the landing page: no certificate note on its row",
          "certificate" not in page.split("<h3", 2)[1] if page.count("<h3") >= 1 else False,
          page.split("<main", 1)[1][:1500])
    post("/bind9/tsig/ghost/delete", {})
    page = post("/changes/zones/apply", {})[2]
    check("removing a TSIG key that is not there is refused at Apply, named", "no TSIG key named &#39;ghost&#39;" in page,
          page.split("<main", 1)[1][:1500])
    post("/changes/zones/discard", {})
    page = get("/8021x/devices")
    check("802.1X · Devices: devices with status lights, owners and roles linked, access; Add device in the actions "
          "bar, no form on the list", "jims-laptop" in page and "VLAN 10" in page and 'class="light bad"' in page
          and 'href="/8021x/devices/jims-laptop"' in page and 'href="/8021x/devices/_new"' in page
          and 'href="/directory/people/jim"' in page and 'href="/8021x/roles/trusted"' in page
          and 'method="post"' not in page.split("<main", 1)[1], page[-3000:])
    page = get("/8021x/devices/jims-laptop")
    check("a device's page: effective permissions, linked certificate, its key links (with pki:issue / pki:sign) in "
          "the actions bar; the owner chosen from People; Unlink as its own form, never in a table cell",
          "Join the network with its certificate" in page and "AB:AB:AB" in page and "Generate key + certificate" in page
          and 'href="/pki?view=issue&amp;device=jims-laptop"' in page and '<select name="owner">' in page
          and "<option selected>jim</option>" in page and 'action="/directory/devices/jims-laptop/certs/unlink"' in page
          and "<td" not in page.split("Certificates", 1)[1].split("</section>", 1)[0], page[-4000:])
    page = get("/8021x/devices/_new")
    # covers: web:get.8021x.devices.* +
    check("Add device: its own page, the owner a choice of People", 'action="/directory/devices/_new"' in page
          and '<select name="owner">' in page and "<option>sam</option>" in page)
    st, loc, page = post("/directory/devices/_new", {"name": "nas", "type": "server", "macs": "AA-BB-CC-00-00-01",
                                                     "role_trusted": "1", "enabled": "1", "owner": "jim"})
    check("Add device: held on Devices until its Apply", loc == "/8021x/devices"
          and "Add device nas" in flash(page) and "/8021x/devices/nas" not in page, (st, loc, flash(page)))
    post("/changes/devices/apply", {})
    page = get("/8021x/devices/nas")
    check("...applied (in memory, real validation): MAC normalised, role applied", "aa:bb:cc:00:00:01" in page
          and "VLAN" in page, page[-3000:])
    post("/directory/devices/_new", {"name": "dup", "macs": "aa:bb:cc:00:00:01"})
    st, loc, page = post("/changes/devices/apply", {})
    check("a MAC already in use is refused at Apply with the reason", "already belongs" in page, page[-1500:])
    post("/changes/devices/discard", {})
    st, loc, page = post("/directory/devices/jims-laptop/certs/anything", {"sha256": ":".join(["AB"] * 32)})
    check("unlinking a certificate answers only its exact route (1.8.6.7): another path under certs/ is 404",
          st == 404 and "AB:AB:AB" in get("/8021x/devices/jims-laptop"), st)
    st, loc, page = post("/directory/devices/jims-laptop/certs/unlink", {"sha256": ":".join(["AB"] * 32)})
    check("unlink a certificate: held, back on the device", loc == "/8021x/devices/jims-laptop"
          and "Unlink a certificate from device jims-laptop" in flash(page), (loc, flash(page)))
    post("/changes/devices/apply", {})
    check("...applied: the certificate is gone", "AB:AB:AB" not in get("/8021x/devices/jims-laptop"))
    st, loc, page = post("/directory/devices/nas", {"type": "server", "macs": "aa:bb:cc:00:00:01", "enabled": "1"})
    check("Save the device: held, back on it", loc == "/8021x/devices/nas" and "Change device nas" in flash(page),
          (loc, flash(page)))
    post("/directory/devices/nas/delete", {})
    page = get("/changes/devices")
    check("the Review: the change with its old and new fields, then the removal", "Change device nas" in page
          and "Remove device nas" in page and "trusted" in page, page[-3000:])
    post("/changes/devices/apply", {})
    check("...applied: nas removed", req("GET", "/8021x/devices/nas")[0] == 404)
    page = get("/8021x/roles")
    check("802.1X · Device roles lists roles with their grants; Add device role in the actions bar",
          "quarantine" in page and "network:mab" in page and 'href="/8021x/roles/_new"' in page)
    page = get("/8021x/roles/trusted")
    check("a device role's page: what it grants, its devices linked, Edit and Remove",
          'href="/8021x/devices/jims-laptop"' in page and 'action="/directory/roles/trusted"' in page
          and 'action="/directory/roles/trusted/delete"' in page, page[-3000:])
    page = get("/8021x/roles/_new")
    # covers: web:get.8021x.roles.* +
    check("Add device role: its own page", 'action="/directory/roles/_new"' in page and 'name="perm_' in page)
    st, loc, page = post("/directory/roles/_new", {"name": "cams", "priority": "50", "vlan": "40"})
    check("Add device role: held on Device roles", loc == "/8021x/roles" and "Add device role cams" in flash(page),
          (loc, flash(page)))
    post("/changes/roles/apply", {})
    check("...applied: the role is there", "VLAN" in get("/8021x/roles/cams") and req("GET", "/8021x/roles/cams")[0] == 200)
    post("/directory/roles/iot/delete", {})
    st, loc, page = post("/changes/roles/apply", {})
    check("a role that still has devices cannot be removed: refused at Apply with why", "still has" in page,
          page[-1500:])
    post("/changes/roles/discard", {})
    check("refused: an unknown device form (404)",
          req("POST", "/directory/devices/jims-laptop/frob", {"csrf": "dev"})[0] == 404)
    page = get("/directory")
    # covers: web:get.directory +
    check("Directory · Overview: the domain, its functional level, its DCs writable or read-only, the roles named "
          "plainly, replication, the sites and the counts linking to their pages",
          "ad.home.arpa" in page and "Windows Server 2008 R2" in page and "pi-edge" in page and "read-only" in page
          and "holds all five roles" in page and "1 link replicating" in page and "edge, lan" in page
          and 'href="/directory/people">People</a>' in page and "NTDS Settings" not in page, page[-3000:])
    check("...and when the link last succeeded (1.8.9.NEW-job-runs)", "Last success: 2026-10-23" in page, page[-3000:])
    page = get("/directory/people")
    check("Directory · People (admin): each person's name linking to their page, user name, e-mail, state light and "
          "last sign-in; Add person; no action inside a row (1.8.6.3)",
          'href="/directory/people/jim"' in page and "jim@home.arpa" in page and 'aria-label="locked"' in page
          and "2026-10-22 08:40" in page and "never" in page and 'href="/directory/people/_new"' in page
          and "<form method=\"post\"" not in page.split("<tbody>", 1)[1].split("</tbody>", 1)[0], page[-3000:])
    page = get("/directory/people?q=LOCKED")
    check("search by any column (the state here, any case): only lee", "lee@home.arpa" in page
          and "jim@home.arpa" not in page and 'value="locked"' in page, page[-2000:])
    check("a search nobody matches says so", "Nobody matches" in get("/directory/people?q=zzz"))
    many = {"users": [{"uid": f"u{i:03}", "name": f"User {i:03}", "mail": "", "locked": False, "state": "active",
                       "last_logon": ""} for i in range(120)], "groups": []}
    pages = [views.people({"user": "u", "csrf": "x", "perms": ["people:read"]}, "list", people=many,
                          query={"page": n}) for n in ("1", "3", "9", "x")]
    check("paged 50 to a page: page 1 holds u000-u049 and a Next link; page 3 the last 20 and a Previous; a page "
          "past the end or not a number shows the last or the first",
          "u049" in pages[0] and "u050" not in pages[0] and "page=2" in pages[0] and "Page 1 of 3" in pages[0]
          and "u119" in pages[1] and "u099" not in pages[1] and "page=2" in pages[1] and "Page 3 of 3" in pages[2]
          and "Page 1 of 3" in pages[3])
    page = get("/directory/people/jim")
    check("a person's page: their details (the 15 fields' filled ones), state and last sign-in, sites, groups, the "
          "certificates fabric issued them and their devices, linked to 802.1X",
          "Engineer" in page and "2026-10-22 08:40" in page and "directory-admins" in page and "CN=jim" in page
          and 'href="/8021x/devices/jims-laptop"' in page and 'aria-label="active"' in page, page[-3000:])
    check("...the actions bar: Reset password and Disable (no Unlock: not locked out); the Edit form with every field "
          "filled from the domain; Groups; Remove with the user name typed back",
          "Reset password" in page and "/directory/people/jim/disable" in page and "/unlock" not in page
          and 'name="employee_id"' in page and 'name="title" value="Engineer"' in page
          and 'action="/directory/people/jim/groups"' in page and 'action="/directory/people/jim/delete"' in page
          and 'name="confirm"' in page)
    check("...a locked-out person's page offers Unlock", "/directory/people/lee/unlock" in get("/directory/people/lee"))
    st, _, _, page = req("GET", "/directory/people/nobody")
    # covers: web:get.directory.people -
    check("a person who is not there: fabric-agent's refusal said on the page, no form, a 404 (2.1.8.21)",
          st == 404 and "no person nobody" in page and "/directory/people/nobody/" not in page, page[-1500:])
    check("refused: an address past a person's page (404)", req("GET", "/directory/people/jim/more")[0] == 404)
    page = get("/directory/people/_new")
    check("Add person on its own page: user name, e-mail, first and last names",
          'action="/directory/people/_new"' in page and 'name="uid"' in page and 'name="first"' in page)
    # Apply per page (manual 1.8.6.5): every change waits on its page until that page's Apply
    st, loc, page = post("/directory/people/sam/disable", {})
    # covers: web:post.directory.people.*.* +
    check("disable a person: held for People's Apply, back on their page, said; nothing changed yet",
          loc == "/directory/people/sam" and "Waiting for Apply: Disable sam" in flash(page)
          and "/directory/people/sam/disable" in page, flash(page))
    check("the top bar: 1 change pending, Review, Apply and Discard; the navigation marks People",
          "<strong>1 change pending</strong>" in page and 'action="/changes/people/apply"' in page
          and 'action="/changes/people/discard"' in page and 'href="/changes/people">Review</a>' in page
          and re.search(r'href="/directory/people"[^>]*>People <span class="count"[^>]*>1</span>', page), page[:2500])
    check("another page's top bar shows none of People's changes", "change pending" not in get("/directory/computers"))
    page = get("/changes/people")
    # covers: web:get.changes.* +
    check("Review: the change in a sentence, was and becomes (enabled: yes, then no), Drop, Apply and Discard all",
          "Disable sam" in page and len(change_ids(page)) == 1 and "Apply 1 change" in page
          and ">enabled: yes<" in page and ">enabled: no<" in page
          and 'action="/changes/people/discard"' in page
          and '<a href="/directory/people" class="active" aria-current="page">' in page, page[-2500:])
    st, loc, page = post("/changes/people/apply", {})
    # covers: web:post.changes.*.apply +
    check("Apply: one job, its queue on the Review (Disable sam done), nothing left pending",
          loc == "/changes/people" and "Applying" in flash(page) and "Disable sam" in page
          and "done" in page and "Nothing waits on this page" in page, page[-2500:])
    page = get("/directory/people/sam")
    check("...sam is disabled now (Enable instead), the bar gone", "/directory/people/sam/enable" in page
          and 'aria-label="disabled"' in page and "change pending" not in page)
    st, loc, page = post("/directory/people/sam/edit", {"first": "Sam", "last": "Reed", "title": "Technician",
                                                         "country": "gb", "manager": "jim", "email": "sam@home.arpa"})
    # covers: web:post.directory.people.*.edit +
    check("Edit: only the changed fields held (title, country), back on the page", loc == "/directory/people/sam"
          and "Waiting for Apply: Edit sam" in flash(page), flash(page))
    st, loc, page = post("/directory/people/sam/edit", {"first": "Sam", "title": ""})
    # covers: web:post.directory.people.*.edit -
    check("refused: an Edit that changes nothing (the title not yet applied), said; nothing more pending",
          "nothing changed" in flash(page) and "<strong>1 change pending</strong>" in page, flash(page))
    st, loc, page = post("/directory/people/lee/unlock", {})
    # covers: web:post.directory.people.*.unlock +
    check("Unlock: held, back on lee's page", loc == "/directory/people/lee" and "Waiting for Apply: Unlock lee"
          in flash(page), flash(page))
    post("/directory/people/sam/enable", {})
    st, loc, page = post("/directory/people/sam/groups", {"group": "directory-admins", "action": "add"})
    # covers: web:post.directory.people.*.groups +
    check("Groups: add sam to a group, held", "Waiting for Apply: Add sam to group directory-admins" in flash(page),
          flash(page))
    st, loc, page = post("/directory/people/sam/delete", {"confirm": "sma"})
    # covers: web:post.directory.people.*.delete -
    check("Remove: held from the person's page, back to People (the typed name checked at Apply)",
          loc == "/directory/people" and "Waiting for Apply: Remove sam" in flash(page), flash(page))
    page = get("/changes/people")
    check("five changes held, in the order made; only the changed fields shown, old and new",
          [m for m in re.findall(r'data-label="Change">([^<]+)', page)][:5]
          == ["Edit sam", "Unlock lee", "Enable sam", "Add sam to group directory-admins", "Remove sam"]
          and "title: Technician" in page and "country: GB" not in page and "country: gb" in page
          and "first:" not in page and "group: directory-admins" in page,
          re.findall(r'data-label="Change">([^<]+)', page))
    st, loc, page = post("/changes/people/apply", {})
    # covers: web:post.changes.*.apply -
    check("Apply stops at the first failure and says which: the removal without its name typed back; the rest done",
          "type the user name" in page and page.count("— failed") + page.count("failed — ") >= 1
          and len(change_ids(page)) == 1 and "Remove sam" in page, page[-3000:])
    check("...its row says failed once, then the reason as given (no doubled \"failed — failed:\")",
          "failed — failed:" not in page and "failed — " in page, page[-3000:])
    page = get("/directory/people/sam")
    check("...applied: sam's title and country changed, enabled, in directory-admins; lee unlocked",
          "Technician" in page and ">GB<" in page and 'aria-label="active"' in page and "directory-admins" in page
          and 'aria-label="active"' in get("/directory/people/lee"), page[-3000:])
    post("/changes/people/discard", {})                # the failed removal
    st, loc, page = post("/directory/people/sam/edit", {"country": "Germany"})
    st, loc, page = post("/changes/people/apply", {})
    check("refused at Apply: a country that is not two letters, said", "two-letter" in page, page[-2000:])
    post("/changes/people/discard", {})
    st, loc, page = post("/directory/people/sam/groups", {"group": "directory-admins", "action": "remove"})
    check("Groups: take sam out of a group, held", "Remove sam from group directory-admins" in flash(page),
          flash(page))
    post("/changes/people/discard", {})
    st, loc, page = post("/changes/people/drop", {"id": "no-such-change"})
    # covers: web:post.changes.*.drop -
    check("refused: dropping a change that is not there", "no such change" in flash(page), flash(page))
    post("/directory/people/sam/delete", {"confirm": "sam"})
    st, loc, page = post("/changes/people/drop", {"id": change_ids(get("/changes/people"))[0]})
    # covers: web:post.changes.*.drop +
    check("Drop the one change: nothing pending", "0 still pending" in flash(page) and not change_ids(page),
          flash(page))
    post("/directory/people/sam/delete", {"confirm": "sam"})
    st, loc, page = post("/changes/people/discard", {})
    # covers: web:post.changes.*.discard +
    check("Discard: every pending change of the page dropped, back on the page", loc == "/directory/people"
          and "Discarded 1 pending change" in flash(page) and "change pending" not in page
          and "sam@home.arpa" in page, flash(page))
    st, loc, page = post("/changes/people/apply", {})
    check("refused: Apply with nothing pending, said", "nothing is pending" in flash(page), flash(page))
    st, loc, page = post("/changes/people/discard", {})
    # covers: web:post.changes.*.discard -
    check("Discard with nothing pending: says nothing was dropped", "Discarded 0" in flash(page), flash(page))
    # covers: web:get.changes.* -
    check("refused: a Review of a page that has none (404)", req("GET", "/changes/nowhere")[0] == 404)
    for path in ("/directory/people/_form/delete", "/directory/people/sam/rename", "/directory/people/sam/x/edit"):
        st, *_ = req("POST", path, {"csrf": "dev", "uid": "sam", "confirm": "sam"})
        check(f"refused: {path} (404: not a form of People)", st == 404, st)
    post("/directory/people/sam/delete", {"confirm": "sam"})
    st, loc, page = post("/changes/people/apply", {})
    # covers: web:post.directory.people.*.delete +
    check("remove a person with the user name typed back, applied -> gone from the list",
          "sam@home.arpa" not in get("/directory/people"), page[-1500:])
    page = get("/directory/groups")
    # covers: web:get.directory.groups +
    check("Directory · Groups: each group with its kind, members and description, linking to its page; Create group",
          'href="/directory/groups/lab-users"' in page and "the site&#39;s" in page and "a tier&#39;s" in page
          and "AD&#39;s own" in page and 'href="/directory/groups/_new"' in page, page[-3000:])
    page = get("/directory/groups?q=tier")
    check("...searched by kind: a tier's group alone", "directory-admins" in page and "lab-users" not in page)
    page = get("/directory/groups")
    check("fabric's computed groups hidden by default, the switch saying how many (1.8.8.3)",
          "grant-lan-helpdesk-who" not in page and "access-1" not in page
          and 'href="/directory/groups?q=&amp;internal=1"' in page and "2 hidden" in page, page[-3000:])
    page = get("/directory/groups?q=grant")
    check("negative: a search does not show a computed group while the switch is off", "grant-lan-helpdesk-who"
          not in page, page[-2000:])
    page = get("/directory/groups?internal=1")
    check("Show fabric's internal groups: each marked computed by fabric, linking to the grant it serves; the "
          "switch kept by the search and the pager",
          "grant-lan-helpdesk-who" in page and "computed by fabric" in page
          and 'href="/directory/access/lan-helpdesk"' in page and 'href="/directory/access"' in page
          and 'name="internal" value="1"' in page and "Hide fabric's internal groups" in page, page[-3000:])
    page = get("/directory/groups?internal=1&q=grant")
    check("...and found by a search while shown", "grant-lan-helpdesk-who" in page and "lab-users" not in page)
    page = get("/directory/groups?internal=yes")
    check("negative: any other value of the switch leaves them hidden", "grant-lan-helpdesk-who" not in page)
    page = get("/directory/groups/lab-users")
    check("a group's two levels: what it grants (a sudo rule, 802.1X's VLAN), its managers and their controls, its "
          "members linked to their pages; Delete group (the site's own), the managers' form, the member forms",
          "lab-restart" in page and "VLAN 30" in page and "dev may add and remove members" in page
          and 'href="/directory/people/sam"' in page and 'action="/directory/groups/lab-users/delete"' in page
          and 'action="/directory/groups/lab-users/managers"' in page and 'name="member"' in page, page[-3000:])
    page = get("/directory/groups/Domain%20Admins")
    check("an AD group: why it is not changed here, no form at all", "left as AD has them" in page
          and 'method="post"' not in page.split("<main", 1)[1].split("</main>", 1)[0], page[-2000:])
    page = get("/directory/groups/directory-admins")
    check("a tier's group: shown, but not deleted here", "only the tier above it" in page
          and "/directory/groups/directory-admins/delete" not in page)
    st, _, _, page = req("GET", "/directory/groups/nope")
    # covers: web:get.directory.groups -
    check("a group that is not there: the refusal said on the page, a 404 (2.1.8.21)", st == 404
          and "no group nope" in page)
    st, loc, page = post("/directory/groups/_new", {"name": "ops", "description": "Operations"})
    # covers: web:post.directory.groups._new +
    check("Create group: held for the Groups page's Apply, back to Groups", loc == "/directory/groups"
          and "Waiting for Apply: Add group ops" in flash(page), flash(page))
    st, loc, page = post("/directory/groups/lab-users/members", {"action": "add", "member": "lee"})
    # covers: web:post.directory.groups.*.members +
    check("a member added: held, back on the group's page", loc == "/directory/groups/lab-users"
          and "Add lee to group lab-users" in flash(page), flash(page))
    st, loc, page = post("/directory/groups/lab-users/managers", {"managers": "dev, jim", "add": "yes",
                                                                  "only_from": "site-lan"})
    # covers: web:post.directory.groups.*.managers +
    check("its managers set: held", "Change the managers of lab-users" in flash(page), flash(page))
    st, loc, page = post("/changes/groups/apply", {})
    check("Apply on Groups: all three done, nothing left pending", "Nothing waits on this page" in page, page[-2500:])
    page = get("/directory/groups/lab-users")
    check("...lee a member, dev and jim managers who may add only, people of site-lan only",
          'href="/directory/people/lee"' in page and "dev, jim may add members, people of site-lan only" in page,
          page[-2500:])
    check("...ops listed", 'href="/directory/groups/ops"' in get("/directory/groups"))
    st, loc, page = post("/directory/groups/lab-users/delete", {})
    st, loc, page = post("/changes/groups/apply", {})
    # covers: web:post.directory.groups.*.delete -
    check("refused at Apply: deleting a group still in use, naming where (a sudo rule, 802.1X)",
          "is in use" in page and "sudo rule lab-restart" in page, page[-2000:])
    post("/changes/groups/discard", {})
    st, loc, page = post("/directory/groups/ops/delete", {})
    st, loc, page = post("/changes/groups/apply", {})
    # covers: web:post.directory.groups.*.delete +
    check("delete a group in use nowhere: gone", 'href="/directory/groups/ops"' not in get("/directory/groups"),
          page[-1500:])
    st, loc, page = post("/directory/groups/_new", {"name": "Bad Name", "description": ""})
    st, loc, page = post("/changes/groups/apply", {})
    # covers: web:post.directory.groups._new -
    check("refused at Apply: a group's name that is not one, said", "2-64 of a-z" in page, page[-1500:])
    post("/changes/groups/discard", {})
    st, loc, page = post("/directory/groups/nope/members", {"action": "add", "member": "lee"})
    # covers: web:post.directory.groups.*.members -
    check("refused when held: a member of a group that is not there, said, nothing pending",
          "no group nope" in flash(page) and "change pending" not in page, flash(page))
    for path in ("/directory/groups/a/b/members", "/directory/groups/lab-users/rename"):
        check(f"refused: {path} (404)", req("POST", path, {"csrf": "dev"})[0] == 404)
    page = get("/directory/policies")
    # covers: web:get.directory.policies +
    check("Directory · Policies: the three kinds as tabs (Password policy shown), the password policy",
          'href="/directory/policies/gpo"' in page and 'href="/directory/policies/sudo"' in page
          and "Minimum length" in page and '<a href="/directory/policies" class="active"' in page, page[-3000:])
    check("Directory · Policies (admin): the password policy form",
          'action="/directory/domain/password-policy"' in page and 'name="lockout_window_minutes"' in page
          and 'name="complexity"' in page)
    st, loc, page = post("/directory/domain/password-policy",
                         {"minimum_length": "16", "history": "24", "minimum_age_days": "0", "maximum_age_days": "0",
                          "lockout_threshold": "5", "lockout_minutes": "15", "lockout_window_minutes": "15",
                          "complexity": "on"})
    check("password policy: held for Policies' Apply", "Waiting for Apply: Change the password policy"
          in flash(page) and "<strong>1 change pending</strong>" in page, flash(page))
    st, loc, page = post("/changes/policies/apply", {})
    check("...applied: the policy, then written into the domain (restarting only what changed), both done; shown",
          "Change the password policy" in page and "Write the policy into the domain" in page
          and "failed" not in page.split("<h2>Queue</h2>")[-1]
          and 'name="minimum_length" required inputmode="numeric" pattern="[0-9]+" value="16"'
          in get("/directory/policies"), page[-2500:])
    for form, why in (({"lockout_minutes": "5", "lockout_window_minutes": "15"}, "at least as long"),
                      ({"minimum_length": "99"}, "from 0 to 64"), ({"history": "lots"}, "whole number")):
        post("/directory/domain/password-policy", form)
        st, loc, page = post("/changes/policies/apply", {})
        check(f"password policy refused at Apply ({why}), saying why; the change still pending, nothing changed",
              why in page and len(change_ids(page)) == 1
              and 'name="minimum_length" required inputmode="numeric" pattern="[0-9]+" value="16"'
              in get("/directory/policies"), page[-2000:])
        post("/changes/policies/discard", {})
    # the sign-in suffixes (1.6.3.21), on Policies with the password policy
    page = get("/directory/policies")
    check("Policies: the sign-in suffix, the others accepted, the three forms, and the form",
          "<h2>Sign-in suffix" in page and "people.example.org" in page
          and "<code>jim</code>, <code>AD\\jim</code> or <code>jim@example.org</code>" in page
          and 'action="/directory/domain/signin-suffix"' in page, page[-3500:])
    st, loc, page = post("/directory/domain/signin-suffix", {"action": "set", "suffix": "Staff.Example.org"})
    check("sign-in suffix: held for Policies' Apply, in a sentence",
          "Waiting for Apply: Set the sign-in suffix to staff.example.org" in flash(page), flash(page))
    post("/directory/domain/signin-suffix", {"action": "add", "suffix": "old.example.org"})
    st, loc, page = post("/changes/policies/apply", {})
    after = get("/directory/policies")
    check("...two changes of one Apply both done (the second not refused for the first), then written into the "
          "domain; the page shows them", "Set the sign-in suffix to staff.example.org" in page
          and "Also accept the sign-in suffix old.example.org" in page and "Write the policy into the domain" in page
          and not change_ids(page) and "<code>jim@staff.example.org</code>" in after and "old.example.org" in after, page[-2500:])
    check("...and the Overview names the suffix beside the Domain short name",
          "<dt>Sign-in suffix</dt><dd>staff.example.org" in get("/directory"), get("/directory")[:1500])
    for form, why in (({"action": "set", "suffix": "nodots"}, "two labels"),
                      ({"action": "add", "suffix": "ad.home.arpa"}, "the AD domain itself"),
                      ({"action": "add", "suffix": "old.example.org"}, "listed already"),
                      ({"action": "remove", "suffix": "never.example.org"}, "is not listed")):
        post("/directory/domain/signin-suffix", form)
        st, loc, page = post("/changes/policies/apply", {})
        check(f"sign-in suffix refused at Apply ({why}), saying why; the change still pending, nothing changed",
              why in page and len(change_ids(page)) == 1
              and "<code>jim@staff.example.org</code>" in get("/directory/policies"), page[-2000:])
        post("/changes/policies/discard", {})
    post("/directory/domain/signin-suffix", {"action": "clear", "suffix": ""})
    st, loc, page = post("/changes/policies/apply", {})
    check("clear: no suffix left; a person's long name is the AD domain's own form again",
          "Clear the sign-in suffixes" in page and "<code>jim@ad.home.arpa</code>" in get("/directory/policies"),
          page[-1500:])
    page = get("/dns-filter?view=lists&fresh=1")
    check("DNS filter, first fetch running: the page refreshes itself (a meta refresh, no script) and says so",
          '<meta http-equiv="refresh" content="10;url=/dns-filter?view=lists&amp;wait=1">' in page
          and "still being fetched" in page and "<script" not in page, page[:800])
    page = get("/dns-filter?view=lists&fresh=1&wait=30")
    check("DNS filter: after 30 refreshes it stops and says what to do", 'http-equiv="refresh"' not in page
          and "Fetch every list now" in page and "after five minutes" in page)
    page = get("/dns-filter?view=lists")
    check("DNS filter: every ticked list has a copy and the catalogue is read -> no refresh",
          'http-equiv="refresh"' not in page and "still being fetched" not in page)
    page = get("/directory/computers")
    # covers: web:get.directory.computers +
    check("Directory · Computers (admin): each computer with its state, type, OS, folder, machine groups and last "
          "sign-in, linking to its page; the search with its type filter, no site filter (1.8.6.14); Add computer",
          'href="/directory/computers/host-1"' in page and "machines/servers" in page and "Windows 11 Pro" in page
          and "hosts-web" in page and "2026-10-05 08:12" in page and 'name="type"' in page and 'name="site"' not in page
          and ">Sites<" not in page and 'href="/directory/computers/_new"' in page and 'aria-label="disabled"' in page,
          page[-3000:])
    check("Directory · Computers: no per-OU log-on editor (retired in D1, 2.3.6.17), no sudo rules (Policies)",
          "Who may sign in" not in page and "/directory/logon/" not in page and "/directory/sudo/" not in page)
    page = get("/directory/computers?type=server")
    check("...filtered by type: the server alone", "host-1" in page and "jims-laptop" not in page)
    page = get("/directory/computers?q=laptop")
    check("...a search: the laptop alone", "jims-laptop" in page and 'href="/directory/computers/host-1"' not in page)
    page = get("/directory/computers?type=toaster&site=mars")
    check("...a filter value that is not a choice is dropped, not refused: every computer",
          "host-1" in page and "jims-laptop" in page)
    page = get("/directory/computers/host-1")
    check("a computer's page: its state, facts (type, OS, folder, machine groups), the grants that reach it "
          "and what each gives there",
          "<dt>Folder</dt><dd>machines/servers</dd>" in page and "<dt>Machine groups</dt><dd>hosts-web</dd>" in page
          and "server-administrators" in page and "sign-in: keyboard, remote; local administrator; sudo: ALL" in page
          and 'aria-label="enabled"' in page, page[-4000:])
    check("...its actions: Disable, Change type, Move to folder, Machine groups, Add a service, Remove; no Sites "
          "(1.8.6.14)", all(f'action="/directory/machines/host-1/{op}"' in page
                            for op in ("disable", "type", "move", "groups", "keytab", "delete"))
          and "/directory/machines/host-1/sites" not in page and "<dt>Sites</dt>" not in page, page[-4000:])
    page = get("/directory/computers/jims-laptop")
    check("...the 802.1X device of the same name, linked; a disabled computer offers Enable",
          'href="/8021x/devices/jims-laptop"' in page and 'action="/directory/machines/jims-laptop/enable"' in page)
    st, _, _, page = req("GET", "/directory/computers/nope")
    # covers: web:get.directory.computers -
    check("a computer that is not there: fabric-agent's refusal said on the page, no form, a 404 (2.1.8.21)",
          st == 404 and "no machine nope in the domain" in page and "/directory/machines/nope/" not in page, page[-1500:])
    check("refused: an address past a computer's page (404)", req("GET", "/directory/computers/host-1/x")[0] == 404)
    page = get("/directory/computers/_new")
    check("Add computer on its own page: host name, type, managed",
          'action="/directory/machines/_new"' in page and 'name="name"' in page and 'name="managed"' in page)
    page = get("/directory/computers/_groups")
    check("the Machine groups tab: each group with its computers linked, delete, the membership and new-group forms",
          'href="/directory/computers/host-1"' in page and 'action="/directory/hostgroups/web/delete"' in page
          and 'action="/directory/hostgroups/_form/members"' in page and 'action="/directory/hostgroups/_new"' in page
          and 'class="section active"' in page, page[-3000:])
    st, loc, page = post("/directory/hostgroups/_new", {"name": "db"})
    check("a new machine group: held on Computers, back on its tab", loc == "/directory/computers/_groups"
          and "Waiting for Apply: Add machine group db" in flash(page), (loc, flash(page)))
    post("/changes/machines/discard", {})
    st, loc, page = post("/directory/machines/host-1/type", {"type": "desktop", "move": "yes"})
    # covers: web:post.directory.machines.*.type +
    check("Change type: held, back on the computer's page", loc == "/directory/computers/host-1"
          and "Waiting for Apply: Set the type of host-1" in flash(page), (loc, flash(page)))
    st, loc, page = post("/directory/machines/host-1/sites", {"action": "add", "site": "edge"})
    check("refused: a computer's sites are not changed in this console (404, said; nothing held)",
          st == 404 and "This console shows only this site" in page, st)
    st, loc, page = post("/directory/machines/host-1/move", {"path": "machines/servers/web"})
    # covers: web:post.directory.machines.*.move +
    check("Move to folder: held", "Waiting for Apply: Move host-1" in flash(page), flash(page))
    st, loc, page = post("/directory/machines/host-1/groups", {"action": "remove", "group": "hosts-web"})
    # covers: web:post.directory.machines.*.groups +
    check("Machine groups: taking it out of one held as the group's member change", loc == "/directory/computers/host-1"
          and "Remove host-1 from machine group hosts-web" in flash(page), flash(page))
    st, loc, page = post("/changes/machines/apply", {})
    check("...the three applied on one Review: its type, folder and machine groups changed",
          page.count(">done<") >= 3 and "Nothing waits" in page, page[-2500:])
    page = get("/directory/computers/host-1")
    check("...and its page says so", "<dt>Type</dt><dd>Desktop</dd>" in page
          and "<dt>Folder</dt><dd>machines/servers/web</dd>" in page and "<dt>Machine groups</dt><dd>none</dd>" in page,
          page[-4000:])
    post("/directory/machines/host-1/type", {"type": "toaster"})
    st, loc, page = post("/changes/machines/apply", {})
    # covers: web:post.directory.machines.*.type -
    check("refused at Apply: a type that is not one, why shown", "type: one of" in page, page[-1500:])
    post("/changes/machines/discard", {})
    post("/directory/machines/host-1/move", {"path": "devices"})
    st, loc, page = post("/changes/machines/apply", {})
    # covers: web:post.directory.machines.*.move -
    check("refused at Apply: a closed folder, why shown", "closed folders" in page, page[-1500:])
    post("/changes/machines/discard", {})
    post("/directory/machines/host-1/groups", {"action": "add", "group": "hosts-nope"})
    st, loc, page = post("/changes/machines/apply", {})
    # covers: web:post.directory.machines.*.groups -
    check("refused at Apply: a machine group that is not there", "no host group hosts-nope" in page, page[-1500:])
    post("/changes/machines/discard", {})
    st, loc, page = post("/directory/machines/host-1/keytab", {"service": "HTTP", "user": "www-data"})
    # covers: web:post.directory.machines.*.keytab +
    check("Add a service: the one command shown at once (200, not held, nothing pending), its SPNs named",
          st == 200 and "sudo fabric-keytab --machine host-1 --service HTTP --user www-data" in page
          and "HTTP/HOST-1" in page and "change pending" not in page, page[-2000:])
    st, loc, page = post("/directory/machines/host-1/keytab", {"service": "cifs", "user": "www-data"})
    # covers: web:post.directory.machines.*.keytab -
    check("...refused: the machine's own service class, why said on its page", loc == "/directory/computers/host-1"
          and "not the machine" in flash(page), (loc, flash(page)))
    st, loc, page = post("/directory/machines/_new", {"name": "ws9", "type": "desktop", "managed": "yes"})
    # covers: web:post.directory.machines._new +
    check("Add computer: held, back to Computers", loc == "/directory/computers"
          and "Waiting for Apply: Add machine ws9" in flash(page), (loc, flash(page)))
    st, loc, page = post("/changes/machines/apply", {})
    check("...applied: its one-time join password shown once, on the Review", "Shown only now" in page
          and "Add machine ws9" in page, page[-2500:])
    check("...a desktop of this site, in the desktops' folder", "machines/desktops" in get("/directory/computers/ws9"))
    post("/directory/machines/_new", {"name": "host-1"})
    st, loc, page = post("/changes/machines/apply", {})
    # covers: web:post.directory.machines._new -
    check("refused at Apply: a name that is taken, why shown", "already taken" in page, page[-1500:])
    post("/changes/machines/discard", {})
    st, loc, page = post("/directory/machines/ws9/delete", {})
    # covers: web:post.directory.machines.*.delete +
    check("Remove computer: held, back to Computers; applied, gone", loc == "/directory/computers"
          and "Waiting for Apply: Remove ws9" in flash(page) and "Remove ws9" in post("/changes/machines/apply", {})[2]
          and 'href="/directory/computers/ws9"' not in get("/directory/computers"), (loc, flash(page)))
    page = get("/directory/ous")
    # covers: web:get.directory.ous +
    check("Directory · OUs: the tree by path (the leaf strong, its parents before it), who keeps each, what each "
          "holds; Create OU offering only where the site's own go",
          '<span class="muted">machines/servers/</span><strong>web</strong>' in page and ">fabric<" in page
          and ">the site<" in page and 'action="/directory/ous/_new"' in page
          and '<option>people/staff</option>' in page and '<option>machines</option>' in page
          and "<option value=\"/\">the domain's root</option>" in page
          and '<option>fabric-hosts</option>' not in page and '<option>devices</option>' not in page, page[-4000:])
    page = get("/directory/ous?ou=people/staff")
    check("an OU of the site's own: what it holds, Rename and Delete",
          "<dt>People</dt><dd>1</dd>" in page and 'action="/directory/ous/_form/rename"' in page
          and 'action="/directory/ous/_form/delete"' in page and 'value="people/staff"' in page, page[-3000:])
    page = get("/directory/ous?ou=machines/servers")
    check("one of fabric's: what it holds (its computers linked to Computers, searched by folder), the OUs in it, no "
          "form", 'href="/directory/computers?q=machines%2Fservers"' in page and ">web</a>" in page
          and "/directory/ous/_form/" not in page and "fabric&#39;s fixed folders" in page, page[-3000:])
    st, _, _, page = req("GET", "/directory/ous?ou=nowhere")
    # covers: web:get.directory.ous -
    check("an OU that is not there: said, no form, a 404 (2.1.8.16)", st == 404 and "No OU nowhere in the domain" in page
          and "/directory/ous/_form/" not in page)
    st, loc, page = post("/directory/ous/_new", {"parent": "people", "name": "contractors"})
    # covers: web:post.directory.ous._new +
    check("Create OU: held for the OUs page's Apply, back to the tree", loc == "/directory/ous"
          and "Waiting for Apply: Add OU contractors" in flash(page), (loc, flash(page)))
    st, loc, page = post("/directory/ous/_form/rename", {"ou": "people/staff", "name": "team"})
    # covers: web:post.directory.ous._form.rename +
    check("Rename: held, back on the OU's page", loc == "/directory/ous?ou=people%2Fstaff"
          and "Rename OU people/staff" in flash(page), (loc, flash(page)))
    st, loc, page = post("/directory/ous/_form/delete", {"ou": "machines/servers/web"})
    # covers: web:post.directory.ous._form.delete +
    check("Delete: held, back to the tree", loc == "/directory/ous" and "Remove OU machines/servers/web" in flash(page),
          (loc, flash(page)))
    st, loc, page = post("/directory/ous/_new", {"parent": "/", "name": "branch"})
    check("Create OU at the domain's root (2.1.6.101): held", "Waiting for Apply: Add OU branch" in flash(page),
          flash(page))
    st, loc, page = post("/changes/ous/apply", {})
    page = get("/directory/ous")
    check("...the four applied on one Review (one thing, the tree: none refuses the next), branch at the root",
          ">contractors<" in page and ">team<" in page and "servers/</span><strong>web" not in page
          and 'href="/directory/ous?ou=branch"' in page and "change pending" not in page, page[-3000:])
    for form, words in (({"parent": "people", "name": "people"}, "choose another"),
                        ({"parent": "fabric-hosts", "name": "x"}, "closed folders")):
        post("/directory/ous/_new", form)
        st, loc, page = post("/changes/ous/apply", {})
        # covers: web:post.directory.ous._new -
        check(f"Create OU refused at Apply, why shown ({words})", words in page, page[-1500:])
        post("/changes/ous/discard", {})
    post("/directory/ous/_form/rename", {"ou": "people", "name": "folks"})
    st, loc, page = post("/changes/ous/apply", {})
    # covers: web:post.directory.ous._form.rename -
    check("Rename refused at Apply: one of fabric's folders", "managed by fabric" in page, page[-1500:])
    post("/changes/ous/discard", {})
    post("/directory/ous/_form/delete", {"ou": "people/team"})
    st, loc, page = post("/changes/ous/apply", {})
    # covers: web:post.directory.ous._form.delete -
    check("Delete refused at Apply while it holds anything, saying so", "is not empty" in page, page[-1500:])
    post("/changes/ous/discard", {})
    check("refused: an unknown OU form (404)", req("POST", "/directory/ous/_form/frob", {"csrf": "dev"})[0] == 404)
    page = get("/directory/kerberos")
    # covers: web:get.directory.kerberos +
    check("Directory · Kerberos: domain sign-in on with its switch, the realm and KDCs, the ticket policy's form, the "
          "SPNs with the duplicate flagged and a computer's linked", "Now <strong>on</strong>" in page
          and 'action="/security/kerberos"' in page and "AD.HOME.ARPA" in page and "pi-core, pi-edge" in page
          and 'action="/directory/domain/kerberos/policy"' in page and 'name="skew_minutes"' in page
          and 'value="10"' in page and "Held by two accounts" in page and "HTTP/wiki.home.arpa" in page
          and 'href="/directory/computers/host-1"' in page, page[-4000:])
    check("refused: an address past Kerberos (404)", req("GET", "/directory/kerberos/x")[0] == 404)
    # covers: web:get.directory.kerberos -
    st, loc, page = post("/directory/domain/kerberos/policy", {"ticket_hours": "8", "renew_days": "5",
                                                                "skew_minutes": "4"})
    # covers: web:post.directory.domain.kerberos.policy +
    check("the ticket policy: held on Kerberos' page until its Apply", loc == "/directory/kerberos"
          and "Change the Kerberos ticket policy" in flash(page), (loc, flash(page)))
    post("/changes/kerberos/apply", {})
    page = get("/directory/kerberos")
    check("...applied: the form shows the new policy, nothing pending", 'value="8"' in page and 'value="4"' in page
          and "change pending" not in page, page[-3000:])
    for form, words in (({"skew_minutes": "30"}, "1 to 15 minutes"), ({"ticket_hours": "200"}, "over the renewal age"),
                        ({"renew_days": "x"}, "whole number")):
        post("/directory/domain/kerberos/policy", form)
        st, loc, page = post("/changes/kerberos/apply", {})
        # covers: web:post.directory.domain.kerberos.policy -
        check(f"the ticket policy refused at Apply, why shown ({words})", words in page, page[-1500:])
        post("/changes/kerberos/discard", {})
    check("refused: an unknown Kerberos form (404)",
          req("POST", "/directory/domain/kerberos/frob", {"csrf": "dev"})[0] == 404)
    st, loc, page = post("/security/kerberos", {"value": "off"})
    # covers: web:post.security.kerberos +
    check("domain sign-in turned off from Kerberos, back on Kerberos saying so", loc == "/directory/kerberos"
          and "kerberos: on → off" in flash(page) and "Now <strong>off</strong>" in page, (loc, flash(page)))
    post("/security/kerberos", {"value": "on"})
    # covers: web:post.security.kerberos -
    check("refused: an address past the sign-in switch (404)",
          req("POST", "/security/kerberos/x", {"csrf": "dev", "value": "on"})[0] == 404)
    page = get("/directory/access")
    # covers: web:get.directory.access +
    check("Directory · Access: each grant with its who, where, what it gives and whom it reaches (one marked as "
          "reaching nobody), linked to its page; the search; Add grant",
          'href="/directory/access/server-administrators"' in page
          and "sign-in: keyboard, remote; sudo: ALL; local administrator" in page and "1 people, 1 machines" in page
          and 'aria-label="reaches nobody"' in page and 'href="/directory/access/_new"' in page, page[-4000:])
    page = get("/directory/access?q=site-lan")
    check("...searched by a where group: the help desk's grant alone", "lan-helpdesk" in page
          and "/directory/access/desktops" not in page)
    page = get("/directory/access/lan-helpdesk")
    check("a grant's page: who, where, what it gives, its groups; the people it reaches and what is where, linked; "
          "Change (its fields filled) and Remove", "people: edit, reset, unlock" in page
          and 'href="/directory/people/sam"' in page and 'href="/directory/computers/host-1"' in page
          and "grant-lan-helpdesk-who" in page and 'action="/directory/grants/lan-helpdesk"' in page
          and 'name="people_reset" value="yes" checked' in page and 'value="site-lan"' in page
          and 'action="/directory/grants/lan-helpdesk/delete"' in page, page[-4000:])
    st, _, _, page = req("GET", "/directory/access/nope")
    # covers: web:get.directory.access -
    check("a grant that is not there: said, no form, a 404 (2.1.8.21)", st == 404 and "no grant nope" in page
          and "/directory/grants/nope" not in page)
    page = get("/directory/access/_new?template=helpdesk")
    # covers: web:get.directory.access._new +
    check("Add grant from a template: its rights switched on, the template carried", 'value="helpdesk" selected' in page
          and 'name="people_unlock" value="yes" checked' in page and 'name="template" value="helpdesk"' in page)
    page = get("/directory/access/_new?template=nonsense")
    # covers: web:get.directory.access._new -
    check("...a template that is not one: an empty grant, nothing carried", 'name="template" value=""' in page
          and ' checked' not in page.split('action="/directory/grants/_new"', 1)[1].split("</form>", 1)[0])
    page = get("/directory/people/lee")
    check("a person's page: the grants that reach them and what each gives, linked to Access (lee: the desktops)",
          'href="/directory/access/desktops"' in page and "/directory/access/lan-helpdesk" not in page
          and "sign-in: keyboard" in page and "server-administrators" not in page, page[-4000:])
    st, loc, page = post("/directory/grants/_new", {"name": "web-ops", "kind": "allow", "who": "lab-users",
                                                    "where": "hosts-web", "signin_remote": "yes",
                                                    "sudo": "/usr/bin/systemctl restart nginx"})
    # covers: web:post.directory.grants._new +
    check("Add grant: held for the Access page's Apply, back to Access", loc == "/directory/access"
          and "Waiting for Apply: Add grant web-ops" in flash(page), (loc, flash(page)))
    st, loc, page = post("/directory/grants/lan-helpdesk", {"who": "helpdesk", "where": "site-lan",
                                                            "people_edit": "yes", "people_reset": "yes"})
    # covers: web:post.directory.grants.* +
    check("Change: held, back on the grant's page", loc == "/directory/access/lan-helpdesk"
          and "Change grant lan-helpdesk" in flash(page), (loc, flash(page)))
    st, loc, page = post("/directory/grants/network-administrators/delete", {})
    # covers: web:post.directory.grants.*.delete +
    check("Remove: held, back to Access", loc == "/directory/access"
          and "Remove grant network-administrators" in flash(page), (loc, flash(page)))
    post("/changes/access/apply", {})
    page = get("/directory/access")
    check("...the three applied on one Review: web-ops listed (remote sign-in, its sudo command), the help desk "
          "without unlock, the network administrators gone",
          "sign-in: remote; sudo: /usr/bin/systemctl restart nginx" in page and "people: edit, reset<" in page
          and "network-administrators" not in page and "change pending" not in page, page[-4000:])
    for form, words in (({"name": "x", "who": "a", "where": "b"}, "a grant&#39;s name"),
                        ({"name": "bad-one", "who": "directory-admins", "where": "site-lan", "people_edit": "yes"},
                         "tiers&#39; groups"),
                        ({"name": "all-root", "who": "Domain Users", "where": "machines-servers", "sudo_all": "yes"},
                         "every command for everyone")):
        post("/directory/grants/_new", form)
        st, loc, page = post("/changes/access/apply", {})
        # covers: web:post.directory.grants._new -
        check(f"Add grant refused at Apply, why shown ({words})", words in page, page[-1500:])
        post("/changes/access/discard", {})
    post("/directory/grants/lan-helpdesk", {"who": "", "where": "site-lan"})
    st, loc, page = post("/changes/access/apply", {})
    # covers: web:post.directory.grants.* -
    check("Change refused at Apply: a who with no group", "who: at least one group" in page, page[-1500:])
    post("/changes/access/discard", {})
    post("/directory/grants/nope/delete", {})
    st, loc, page = post("/changes/access/apply", {})
    # covers: web:post.directory.grants.*.delete -
    check("Remove refused: a grant that is not there", "no grant nope" in page, page[-1500:])
    post("/changes/access/discard", {})
    page = get("/directory/policies/sudo")
    # covers: web:get.directory.policies.sudo +
    check("Policies · Sudo rules (admin): who made each, remove only for fabric's, the add form aiming at a host group",
          'action="/directory/sudo/web-restart/delete"' in page and "/directory/sudo/backup/delete" not in page
          and 'action="/directory/sudo/_new"' in page and '<option value="hosts-web">' in page
          and "/usr/bin/systemctl restart nginx" in page and "read-only" in page, page[-3000:])
    st, loc, page = post("/directory/sudo/web-restart/delete", {})
    check("a sudo rule's removal: held on Policies, back on its tab", loc == "/directory/policies/sudo"
          and "Waiting for Apply: Remove web-restart" in flash(page) and "<strong>1 change pending</strong>" in page,
          (loc, flash(page)))
    post("/directory/domain/password-policy", {"minimum_length": "17"})
    page = get("/changes/policies")
    check("...the password policy joins it on the same Apply (one Review for the three kinds)",
          re.findall(r'data-label="Change">([^<]+)', page)[:2] == ["Remove web-restart", "Change the password policy"],
          re.findall(r'data-label="Change">([^<]+)', page))
    post("/changes/policies/discard", {})
    st, loc, page = post("/directory/machines/host-1/disable", {})
    # covers: web:post.directory.machines.*.* +
    check("disable a computer: held on Computers, back on its page", loc == "/directory/computers/host-1"
          and "Waiting for Apply: Disable host-1" in flash(page), loc)
    st, loc, page = post("/changes/machines/apply", {})
    check("...applied: done in the queue", "Disable host-1" in page and "Nothing waits" in page, page[-1500:])
    page = get("/directory/policies/gpo?match=example")
    # covers: web:get.directory.policies.gpo +
    check("Policies · Group Policy (admin): what is set, a search with a set form per policy",
          "ExampleText" in page and "/directory/gpo/set" in page and "Example setting" in page
          and 'action="/directory/policies/gpo"' in page)
    st, loc, held_page = post("/directory/gpo/clear", {"policy": "ExampleText"})
    check("a Group Policy change: held on Policies, back on its tab", loc == "/directory/policies/gpo"
          and "Waiting for Apply: Clear policy ExampleText" in flash(held_page), (loc, flash(held_page)))
    post("/changes/policies/discard", {})
    check("...the site's enforced controls listed apart, and a policy may be set as a control (2.1.6.20)",
          "fabric: lan controls" in page and "ExampleLocked" in page and 'name="control"' in page)
    page = get("/pki?view=issue&device=printer")
    check("PKI generate form offers devices, prefilled from the device page",
          "<option selected>printer</option>" in page and 'value="printer.home.arpa"' in page)
    page = get("/secrets")
    check("Secrets · Status: unsealed, static seal, engines, a link to fabric's secrets", "Unsealed" in page
          and "static" in page and "fabric/" in page and 'href="/secrets/secrets"' in page)
    page = get("/secrets/disk")
    check("Secrets · Disk encryption: LUKS with the same YubiKey (FIDO2) or USB stick, untested note",
          "systemd-cryptenroll --fido2-device=auto" in page and "/luks.key:UUID=" in page and "Untested" in page)
    page = get("/secrets/secrets")
    check("secrets: fabric's own entry, OpenBao UI link (OIDC), break glass", "fabric/secrets" in page
          and "ui/vault/auth?with=oidc" in page and "break-glass" in page)
    page = get("/secrets/unlock")
    check("Secrets · Unlock methods: slots, kill-switch state, the key-file warning", "Kill switch off" in page
          and "YubiKey 5 Nano" in page and "Remove the key file" in page
          and 'href="/secrets/remove?slot=local"' in page)
    main = page.split("<main", 1)[1]
    check("Secrets · Unlock methods: each method lit and linked to its page, no form in the list",
          'href="/secrets/method?slot=local"' in main and 'method="post"' not in main, main[-2000:])
    page = get("/secrets/method?slot=local")
    check("an unlock method's page: its facts, Test (the host name typed) and a link to Remove",
          "Key file" in page and 'action="/openbao/slots/local/test"' in page and 'name="confirm"' in page
          and 'href="/secrets/remove?slot=local"' in page, page[-2500:])
    # covers: web:post.openbao.slots.*.test +
    st, loc, page = post("/openbao/slots/local/test", {"confirm": "pi-core"})
    check("Test an unlock method: done at once, back on its page, said", loc == "/secrets/method?slot=local"
          and "Test passed" in flash(page), (loc, flash(page)))
    check("pages for an unlock method that is not there answer 404 (2.1.8.16)",
          [req("GET", p)[0] for p in ("/secrets/method?slot=nope", "/secrets/remove?slot=nope")] == [404, 404])
    page = get("/secrets/add-security-key")
    check("add security key: PKCS#11 tokens, enrolled one disabled, untested-hardware note; Unlock methods marked",
          "23456799" in page and "already an unlock method" in page and 'name="pin"' in page and "untested" in page
          and 'value="/usr/lib/aarch64-linux-gnu/libykcs11.so.2|23456799"' in page
          and '<a href="/secrets/unlock" class="active"' in page)
    token = "/usr/lib/aarch64-linux-gnu/libykcs11.so.2|23456799"
    st, loc, page = post("/openbao/slots/add-security-key", {"token": token, "pin": "x", "label": "safe key",
                                                             "confirm": "wrong"})
    check("vault changes need the host name typed", loc == "/secrets/unlock" and "to confirm" in flash(page), loc)
    post("/openbao/slots/add-security-key", {"token": token, "pin": "x", "label": "safe key", "confirm": "pi-core"})
    post("/openbao/slots/local/remove", {"confirm": "pi-core"})
    page = get("/secrets/unlock")
    check("add a second key, remove the key file: kill switch armed", "safe key" in page and "Kill switch armed" in page
          and "/etc/fabric/openbao/unseal.key" not in page)
    post("/openbao/rotate", {"confirm": "pi-core"})
    check("rotate: new key version on every present method", "fabric-2" in get("/secrets/unlock"))
    # covers: web:get.8021x.devices.* web:get.8021x.roles.* web:get.secrets.* -
    check("a page per name refuses a name that is not there: a device, a role (the agent's 404), a Secrets page",
          [req("GET", p)[0] for p in ("/8021x/devices/ghost", "/8021x/roles/ghost", "/secrets/nowhere")]
          == [404, 404, 404], [req("GET", p)[0] for p in ("/8021x/devices/ghost", "/8021x/roles/ghost",
                                                            "/secrets/nowhere")])
    # covers: web:get.8021x.devices.* web:get.8021x.roles.* web:get.secrets.* +
    check("...and opens one that is", [req("GET", p)[0] for p in ("/8021x/devices/printer", "/8021x/roles/iot",
                                                                   "/secrets/unlock")] == [200, 200, 200])
    st, _, _, page = req("GET", "/preview/denied")
    check("preview of a refused sign-in", st == 403 and "Your account" in page)

# every navigation page, opened with its permission and refused without it, per bundle (manual 1.8.6.9):
# covers: web:get.overview.doctor web:get.overview.updates web:get.audit web:get.dns.zones web:get.dns-filter +-
# covers: web:get.kea web:get.pki web:get.pki.acme web:get.pki.lifetimes web:get.directory.people +-
# covers: web:get.directory.policies +-
# covers: web:get.directory.computers web:get.directory.policies.gpo web:get.directory.policies.sudo +-
# covers: web:get.8021x web:get.8021x.decisions +-
# covers: web:get.8021x.guides web:get.8021x.devices web:get.8021x.roles web:get.secrets +-
# covers: web:get.settings web:get.settings.sign-in web:get.settings.backups +-
# covers: web:get.account web:get.account.groups +
for bundle, entries in ENTRIES.items():
    with serve(None if bundle == "admin" else bundle):
        shown = [label for _, label in nav(get({"fabric-pki-operator": "/pki", "none": "/account"}.get(bundle, "/")))]
        check(f"--as {bundle}: the navigation shows exactly its entries ({', '.join(entries)})", shown == entries,
              shown)
        perms, wrong = set(BUNDLES.get(bundle, ())), []
        if bundle == "admin":                 # the preview's admin is a Domain Admin: Backups (1.3.7.9)
            perms.add(views.BACKUPS)
        for entry, label, pages in views.NAV:
            for href, plabel, need in pages:
                may = not need or bool(perms & set(need))
                st = req("GET", href)[0]
                if may != (st == 200):
                    wrong.append((href, st))
        check(f"--as {bundle}: every page opens with its permission and is refused (403) without it", not wrong,
              wrong)

with serve():
    # what each display says of its data's age (1.8.9.NEW-job-runs)
    page = get("/")
    card = page.split("<h2>Scheduled jobs</h2>", 1)[-1].split("</section>", 1)[0]
    check("Overview: Scheduled jobs: each job in words with its last run, a failed one with the command that shows why, "
          "one with none since the host started", "Renews the service certificates" in card and " UTC" in card
          and "journalctl -u fabric-grants" in card and "not since this host started" in card
          and 'aria-label="skipped"' in card and 'aria-label="running now"' in card, card)
    check("the scan page and a zone say when the address plan was read; Sync now when the poll last ran",
          "as this site read it at" in get("/networks/scan") and "as this site read it at" in get("/dns/zones?zone=iot.home.arpa")
          and "The poll last ran at" in get("/networks"))
    page = get("/dns-filter?view=rules")
    check("DNS filter: a list that blocks a domain above fabric's own is a warning on every section, naming both "
          "(1.12.3.NEW-parent-blocked)", "arpa is blocked" in page and "top-level domains" in page
          and "arpa is blocked" in get("/dns-filter"), page[-3000:])
    # the sizing advice (1.8.8.8): the card on Health, the banner while critical, the person's own dismissal
    page = get("/")
    check("Overview: the Sizing card names the numbers, the gap and what would close it, with Dismiss",
          "<h2>Sizing</h2>" in page and "122 MiB below the recommended 250 MiB" in page
          and "Last worked out at 3 Nov 2026, 09:12:00 UTC." in page
          and "raise samba_mem_limit" in page and 'action="/overview/sizing/dismiss"' in page, page[-3000:])
    page = get("/directory/people")
    check("the banner on every page while one is critical, for settings:admin",
          "sizing-banner" in page and "122 MiB below" in page
          and "as worked out at 3 Nov 2026, 09:12:00 UTC" in page, page[:2500])
    st, loc, page = post("/overview/sizing/dismiss", {"resource": "ram"})
    # covers: web:post.overview.sizing.dismiss +
    check("Dismiss: back at the Overview, that alert gone, the other still there", st == 303 and loc == "/"
          and "352 MiB below" not in get("/") and "122 MiB below" in get("/"), (st, loc))
    st, loc, page = post("/overview/sizing/dismiss", {"resource": "nonsense"})
    # covers: web:post.overview.sizing.dismiss -
    check("negative: dismissing what is not an alert now is refused, saying why", st == 303 and loc == "/"
          and "no sizing alert" in page, (st, loc, page[-800:]))
with serve():
    # a page drawn from kept data (1.8.9.4, 2.1.8.45): the line and its Refresh, without script
    page = get("/overview/updates")
    check("a kept page says how old it is, with Refresh in a plain form", "Updated 20 s ago" in page
          and 'action="/kept/refresh"' in page and 'name="read" value="updates"' in page
          and 'name="back" value="/overview/updates"' in page, page[:3000])
    check("a page not kept says neither", "Updated " not in get("/audit") and "/kept/refresh" not in get("/audit"))
    # every display says when its data was read (1.8.9.7)
    stamp = r"\d{1,2} [A-Z][a-z]{2} 20\d\d, \d\d:\d\d:\d\d UTC"
    check("a kept page also says when its data was read, as a time in UTC",
          re.search(r"Updated 20 s ago, at " + stamp, page), page[page.find("Updated"):][:200])
    check("every page of the console says when it was drawn, a page not kept too",
          all(re.search(r"This page was drawn at " + stamp, get(path))
              for path in ("/", "/audit", "/kea", "/dns-filter?view=rules", "/overview/updates")))
    st, loc, _ = post("/kept/refresh", {"read": "updates", "back": "/overview/updates"})[:3]
    # covers: web:post.kept.refresh +
    check("Refresh reads again and comes back to the page", st == 303 and loc == "/overview/updates", (st, loc))
    st, loc, page = post("/kept/refresh", {"read": "updates", "back": "/overview/updates"})
    # covers: web:post.kept.refresh -
    check("negative: Refresh again too soon is refused, saying when", st == 303 and loc == "/overview/updates"
          and "it can run again in 30 s" in page, (st, loc, page[-800:]))
    st, loc, _ = post("/kept/refresh", {"read": "overview", "back": "//evil.example/"})[:3]
    # covers: web:post.kept.refresh -
    check("negative: a `back` off this site goes home", st == 303 and loc == "/", (st, loc))
    # the budget (2.1.8.43): here, what the web process itself adds to each page, with fabric-agent stubbed;
    # the agent's share is measured on the test Pi (tests/host/page_speed.py --budget)
    speed = importlib.util.spec_from_file_location(
        "page_speed", os.path.join(REPO, "tests", "host", "page_speed.py"))
    page_speed = importlib.util.module_from_spec(speed)
    speed.loader.exec_module(page_speed)
    slow = {}
    for path in page_speed.PAGES:
        times = []
        for _ in range(3):
            began = time.perf_counter()
            get(path)
            times.append((time.perf_counter() - began) * 1000)
        slow[path] = round(min(times))
    check(f"every page's own time within the budget of {page_speed.BUDGET_MS} ms (slowest here: "
          f"{max(slow.values())} ms)", max(slow.values()) <= page_speed.BUDGET_MS, slow)
with serve("fabric-auditor"):
    page = get("/")
    check("an auditor (status:read, no settings:admin): the card, no banner", "<h2>Sizing</h2>" in page
          and "sizing-banner" not in page, page[-2000:])
with serve("none"):
    st, _, page = req("GET", "/")[:3] if False else (0, "", get("/account"))
    check("negative: no role (no status:read): neither card nor banner", "<h2>Sizing</h2>" not in page
          and "sizing-banner" not in page, page[-1500:])
    st = post("/overview/sizing/dismiss", {"resource": "ram"})[0]
    check("negative: ...and a dismissal is refused (403)", st == 403, st)

with serve("fabric-helpdesk"):
    page = get("/directory/people/sam")
    check("helpdesk: Add person, Reset password and Edit (people:edit)", "/directory/people/_new"
          in get("/directory/people") and "Reset password" in page and 'action="/directory/people/sam/edit"' in page)
    post("/directory/people/_new", {"uid": "dana", "first": "Dana", "last": "Lee", "email": "dana@home.arpa"})
    post("/directory/people/sam/reset", {})
    st, loc, page = post("/changes/people/apply", {})
    secrets_shown = re.findall(r'<code class="secret">([^<]+)</code>', page)
    check("helpdesk: add a person and reset one, applied -> each one-time password shown once, on the Review",
          "Shown only now" in page and "Add person dana" in page and "Reset the sign-in of sam" in page
          and len(secrets_shown) == 2, page[-2500:])
    page = get("/changes/people")
    check("...and not again: a second look shows no password", "Shown only now" not in page
          and not any(x in page for x in secrets_shown))
    check("...never in an address or the queue: no password in the job's result or a link",
          not any(x in get("/directory/people") for x in secrets_shown))
    post("/directory/people/jim/reset", {})
    st, loc, page = post("/changes/people/apply", {})
    check("helpdesk: an admin's sign-in cannot be reset (refused at Apply, why shown)", "only an admin" in page,
          page[-1500:])
    post("/changes/people/discard", {})
    page = get("/directory/people/sam")
    check("helpdesk: Disable, and the group and remove forms greyed (people:groups, people:remove are admins')",
          "/directory/people/sam/disable" in live_forms(page) and not {"/directory/people/sam/groups",
          "/directory/people/sam/delete"} & set(live_forms(page)) and greyed(page, "people:remove"), live_forms(page))
    post("/directory/people/sam/disable", {})
    st, loc, page = post("/changes/people/apply", {})
    check("helpdesk: disable a plain user", "Disable sam" in page and "Nothing waits" in page, page[-1500:])
    post("/directory/people/jim/disable", {})
    st, loc, page = post("/changes/people/apply", {})
    check("helpdesk: refused: disabling an admin", "only an admin" in page, page[-1500:])
    post("/changes/people/discard", {})
    page = get("/8021x/devices/jims-laptop")
    check("helpdesk: a device's page without the key and certificate links (no pki:issue or pki:sign, 1.8.6.7)",
          "jims-laptop" in page and "/pki?view=issue" not in page and "/pki?view=sign" not in page)

with serve():
    # Create in... (2.1.6.101, 1.8.8.5): each create form offers the OUs the DC says the kind may be put in
    page = get("/directory/people/_new")
    check("Add person: Create in... offers any OU (people/staff, machines/servers), never service-accounts or a closed "
          "one (2.1.6.106)",
          'name="ou"' in page and "<option>people/staff</option>" in page
          and "<option>machines/servers</option>" in page and "<option>service-accounts</option>" not in page
          and "<option>devices</option>" not in page, page[-2500:])
    page = get("/directory/groups/_new")
    check("Create group: Create in... offers any OU but never the grants' groups/fabric",
          'name="ou"' in page and "<option>groups</option>" in page and "<option>groups/fabric</option>" not in page
          and "<option>people/staff</option>" in page, page[-2500:])
    page = get("/directory/computers/_new")
    check("Add computer: Create in... offers any OU (machines/servers/web, people/staff), never fabric-hosts",
          'name="ou"' in page and "<option>machines/servers/web</option>" in page
          and "<option>fabric-hosts</option>" not in page and "<option>people/staff</option>" in page,
          page[-2500:])
    st, loc, page = post("/directory/people/_new", {"uid": "kim", "first": "Kim", "last": "Lee",
                                                    "email": "kim@home.arpa", "ou": "people/staff"})
    # covers: web:post.directory.people._new +
    check("Add person in people/staff: held, the OU in its change", "Waiting for Apply: Add person kim" in flash(page)
          or "kim" in flash(page), flash(page))
    st, loc, page = post("/changes/people/apply", {})
    check("...applied: kim made, nothing refused", "kim" in get("/directory/people?q=kim")
          and "closed folders" not in page, page[-1500:])
    post("/directory/people/_new", {"uid": "lou", "first": "Lou", "last": "Ma", "email": "lou@home.arpa",
                                    "ou": "service-accounts"})
    st, loc, page = post("/changes/people/apply", {})
    # covers: web:post.directory.people._new -
    check("negative: a person created in service-accounts is refused at Apply, saying why",
          "holds service accounts only" in page, page[-1500:])
    post("/changes/people/discard", {})
    post("/directory/groups/_new", {"name": "teamx", "description": "", "ou": "groups/fabric"})
    st, loc, page = post("/changes/groups/apply", {})
    # covers: web:post.directory.groups._new -
    check("negative: a group created in the grants' groups/fabric is refused at Apply, saying why", "groups/fabric"
          in page and "closed folders" in page, page[-1500:])
    post("/changes/groups/discard", {})
    post("/directory/machines/_new", {"name": "ws7", "managed": "yes", "ou": "machines/servers/web"})
    st, loc, page = post("/changes/machines/apply", {})
    page = get("/directory/computers/ws7")
    # covers: web:post.directory.machines._new +
    check("Add computer in machines/servers/web: applied, filed there", "machines/servers/web" in page, page[-2500:])
    post("/directory/machines/_new", {"name": "ws8", "managed": "yes", "ou": "devices"})
    st, loc, page = post("/changes/machines/apply", {})
    # covers: web:post.directory.machines._new -
    check("negative: a computer created in a closed folder is refused at Apply, saying why", "closed folders"
          in page, page[-1500:])
    post("/changes/machines/discard", {})

with serve():
    # the directory browser (1.8.8.4) and Move to... (1.8.8.5, 2.1.8.37): links and forms only, no script
    page = get("/directory/tree")
    # covers: web:get.directory.tree +
    check("Browse: in the navigation; the tree from the domain (fabric's folders marked, AD's containers), its "
          "contents; the grants' computed groups' OU left out",
          'href="/directory/tree"' in page and 'href="/directory/tree?ou=people"' in page
          and 'href="/directory/tree?ou=Users"' in page and "groups%2Ffabric" not in page, page[-4000:])
    page = get("/directory/tree?ou=groups")
    check("an OU opened: the tree open to it, its groups listed, each linking to its page, with Move to...",
          'aria-current="page">groups<' in page and 'href="/directory/groups/lab-users"' in page
          and "move=group%3Alab-users" in page and 'href="/directory/tree?ou=groups%2Ffabric"' not in page,
          page[-4000:])
    page = get("/directory/tree?ou=groups&internal=1")
    check("Show fabric's internal groups: the computed groups' OU in the tree", 'ou=groups%2Ffabric' in page
          and "Hide fabric's internal groups" in page, page[-3000:])
    st, _, _, page = req("GET", "/directory/tree?ou=nowhere")
    # covers: web:get.directory.tree -
    check("negative: an OU that is not there: a 404, the DC's words", st == 404 and "no OU nowhere" in page,
          page[-1500:])
    page = get("/directory/tree?q=jim&whole=1")
    check("a search of the whole domain: jim found, where he is said", 'href="/directory/people/jim"' in page
          and "in people" in page, page[-3000:])
    page = get("/directory/tree?q=j&whole=1")
    check("negative: a whole-domain search of one character is refused, saying why", "at least 2 characters" in page,
          page[-2000:])
    page = get("/directory/tree?ou=people&move=person%3Ajim")
    check("Move to...: a form for jim, its choices any OU but service-accounts, back to the browser after",
          'action="/directory/people/jim/move"' in page and "<option>people/staff</option>" in page
          and "<option>machines/servers</option>" in page and "<option>service-accounts</option>" not in page
          and 'name="back" value="/directory/tree?ou=people"' in page, page[-3000:])
    st, loc, page = post("/directory/people/jim/move", {"path": "people/staff", "back": "/directory/tree?ou=people"})
    # covers: web:post.directory.people.*.move +
    check("Move jim to people/staff: held for People's Apply, back in the browser", loc == "/directory/tree?ou=people"
          and "Move jim" in flash(page), (loc, flash(page)))
    st, loc, page = post("/changes/people/apply", {})
    check("...applied: jim in people/staff", 'href="/directory/people/jim"' in get("/directory/tree?ou=people/staff"),
          page[-1500:])
    post("/directory/people/jim/move", {"path": "service-accounts", "back": "/directory/tree?ou=people"})
    st, loc, page = post("/changes/people/apply", {})
    # covers: web:post.directory.people.*.move -
    check("negative: a person moved into service-accounts is refused at Apply, saying why",
          "holds service accounts only" in page, page[-1500:])
    post("/changes/people/discard", {})
    st, loc, page = post("/directory/people/jim/move", {"path": "people", "back": "https://elsewhere.test/x"})
    check("negative: a move's way back that is not the browser's is ignored (no open redirect): the person's page",
          loc == "/directory/people/jim", loc)
    post("/changes/people/discard", {})
    st, loc, page = post("/directory/groups/lab-users/move", {"path": "groups", "back": "/directory/tree?ou=groups"})
    st, loc, page = post("/changes/groups/apply", {})
    # covers: web:post.directory.groups.*.move +
    check("Move a group (lab-users) to OU=groups: applied", "closed folders" not in page
          and "stays where fabric put it" not in page, page[-1500:])
    post("/directory/people/jim/move", {"path": "machines/servers", "back": "/directory/tree?ou=people"})
    st, loc, page = post("/changes/people/apply", {})
    check("Move a person out of OU=people, to machines/servers (any OU, 2.1.6.106): applied, listed there",
          'href="/directory/people/jim"' in get("/directory/tree?ou=machines/servers"), page[-1500:])
    post("/directory/people/jim/move", {"path": "people/staff"})
    post("/changes/people/apply", {})
    post("/directory/groups/grant-lan-helpdesk-who/move", {"path": "groups"})
    st, loc, page = post("/changes/groups/apply", {})
    # covers: web:post.directory.groups.*.move -
    check("negative: one of fabric's computed groups refuses a move, saying what it is",
          "stays where fabric put it" in page, page[-1500:])
    post("/changes/groups/discard", {})

with serve("fabric-auditor"):
    page = get("/dns/zones")
    check("--as fabric-auditor: records shown, no add form", "nas" in page and "/add" not in page
          and "dev-fabric-auditor" in page)
    page = get("/dns/zones?view=landing")
    check("--as fabric-auditor: the landing page's links shown, its add and remove forms greyed (dns:write)",
          "https://nas.home.arpa:5001/" in page and live_forms(page) == [] and greyed(page, "dns:write"),
          live_forms(page))
    page = get("/directory/policies")
    check("--as fabric-auditor: the password policy shown in its greyed form (domain:admin)",
          "Minimum length" in page and live_forms(page) == [] and greyed(page, "domain:admin"), live_forms(page))
    st, loc, page = post("/directory/domain/password-policy", {"minimum_length": "4"})
    check("--as fabric-auditor: refused: holding a password policy change, the permission named (domain:admin); "
          "nothing pending", "you need the permission domain:admin" in flash(page)
          and "change pending" not in page, flash(page))
    page = get("/directory/groups/lab-users")
    check("--as fabric-auditor: a group's page with Delete, the managers' and the members' forms greyed "
          "(groups:admin; not a manager)", "lab-restart" in page and live_forms(page) == []
          and greyed(page, "groups:admin") and req("GET", "/directory/groups/_new")[0] == 403, live_forms(page))
    st, loc, page = post("/directory/groups/lab-users/managers", {"managers": "x"})
    # covers: web:post.directory.groups.*.managers -
    check("--as fabric-auditor: refused: holding a managers change, the permission named (groups:admin)",
          "groups:admin" in flash(page) and "change pending" not in page, flash(page))
    page = get("/directory/computers/host-1")
    check("--as fabric-auditor: a computer's page, its grants, every action greyed (machines:admin)",
          "server-administrators" in page and live_forms(page) == [] and greyed(page, "machines:admin")
          and req("GET", "/directory/computers/_new")[0] == 403, live_forms(page))
    for op, form in (("disable", {}), ("delete", {}), ("type", {"type": "server"}),
                     ("move", {"path": "machines"})):
        st, loc, page = post(f"/directory/machines/host-1/{op}", form)
        # covers: web:post.directory.machines.*.* web:post.directory.machines.*.delete -
        check(f"--as fabric-auditor: refused: holding a computer's {op}, the permission named (machines:admin)",
              "machines:admin" in flash(page) and "change pending" not in page, flash(page))
    page = get("/directory/access/lan-helpdesk")
    check("--as fabric-auditor: a grant's page with Change and Remove greyed, and Add grant greyed (groups:admin)",
          "people: edit, reset, unlock" in page and live_forms(page) == [] and greyed(page, "groups:admin")
          and 'href="/directory/access/_new"' not in get("/directory/access")
          and req("GET", "/directory/access/_new")[0] == 403, live_forms(page))
    st, loc, page = post("/directory/grants/lan-helpdesk/delete", {})
    check("--as fabric-auditor: refused: holding a grant's removal, the permission named (groups:admin)",
          "groups:admin" in flash(page) and "change pending" not in page, flash(page))
    page = get("/directory/ous?ou=people/staff")
    check("--as fabric-auditor: an OU of the site's with Rename and Delete greyed (ous:admin), and Create OU greyed",
          "<dt>People</dt><dd>1</dd>" in page and live_forms(page) == [] and greyed(page, "ous:admin")
          and live_forms(get("/directory/ous")) == [], live_forms(page))
    st, loc, page = post("/directory/ous/_new", {"parent": "people", "name": "x"})
    check("--as fabric-auditor: refused: holding Create OU, the permission named (ous:admin)",
          "ous:admin" in flash(page) and "change pending" not in page, flash(page))
    page = get("/directory/people")
    check("--as fabric-auditor: people listed, no Add person", "jim@home.arpa" in page
          and "/directory/people/_new" not in page)
    page = get("/directory/people/sam")
    check("--as fabric-auditor: a person's page with every action greyed, naming its permission",
          "sam@home.arpa" in page and live_forms(page) == [] and greyed(page, "people:reset"), live_forms(page))
    check("--as fabric-auditor: refused: Add person's page (403, people:create)",
          req("GET", "/directory/people/_new")[0] == 403)
    st, loc, page = post("/directory/people/sam/unlock", {})
    # covers: web:post.directory.people.*.unlock -
    check("--as fabric-auditor: refused: holding an Unlock, the permission named (people:reset)",
          "people:reset" in flash(page) and "change pending" not in page, flash(page))
    st, loc, page = post("/directory/people/sam/groups", {"group": "users", "action": "remove"})
    # covers: web:post.directory.people.*.groups -
    check("--as fabric-auditor: refused: a group change, the permission named (people:groups)",
          "people:groups" in flash(page), flash(page))
    page = get("/overview/updates")
    check("--as fabric-auditor: the Updates table, its update and roll-back buttons greyed (images:update)",
          "postgres" in page and not [f for f in live_forms(page) if f.startswith("/overview/images/")]
          and greyed(page, "images:update"), live_forms(page))
    st, _, _, _ = req("POST", "/overview/images/postgres/update", {"csrf": "dev"})
    check("--as fabric-auditor: refused: an image update (403, images:update)", st == 403, st)
    page = get("/pki/acme")
    check("--as fabric-auditor: the ACME view with enroll and withdraw greyed", "nas.home.arpa" in page
          and live_forms(page) == [] and 'href="/stepca/acme/' not in page, live_forms(page))
    page = get("/pki/issued/3b07d2")
    st, loc, done = post("/stepca/revoke", {"target": "3b07d2", "reason": "superseded"})
    check("--as fabric-auditor: a certificate's page with Revoke greyed; a revocation refused (pki:revoke), still "
          "valid", "printer.home.arpa" in page and live_forms(page) == [] and greyed(page, "pki:revoke")
          and (st == 403 or (st == 303 and "pki:revoke" in flash(done)))
          and "expires soon" in get("/pki/issued/3b07d2"), (st, loc, flash(done)))
    page = get("/pki/lifetimes")
    st, loc, done = post("/stepca/lifetimes", {"service_days": "40"})
    check("--as fabric-auditor: Lifetimes shown in its greyed form; a change refused (pki:settings), nothing pending",
          'value="47"' in page and live_forms(page) == [] and greyed(page, "pki:settings")
          and "pki:settings" in flash(done)
          and "change pending" not in done, (st, loc, flash(done)))

# My account (manual 1.8.6.6): a person with no fabric role signs in to it alone, and so does everyone else
with serve("none"):
    st, loc, _, _ = req("GET", "/")
    check("--as none: / goes to My account (the Overview is not theirs)", st == 303 and loc == "/account", (st, loc))
    page = get("/account")
    check("--as none: no site selector for anyone (one site per console, 1.8.6.14)",
          "sitepick" not in page and 'href="/sites/' not in page, page[:2500])
    check("--as none: My account shows their details (read-only), the password form, the sign-in factors, their "
          "certificates and devices; no form changes the details", "My details" in page and "Engineer" in page
          and 'action="/account/password"' in page and "Sign-in factors" in page and "CN=dev-none" in page
          and "jims-laptop" in page and "/directory/people" not in page, page[-3000:])
    check("--as none: the password fields are never filled in, and say what they are for the browser",
          'autocomplete="current-password"' in page and page.count('autocomplete="new-password"') == 2
          and 'type="password" name="current" autocomplete="current-password" required>' in page)
    for form, why in (({"current": "nope", "new": "abcdefgh1", "again": "abcdefgh1"}, "the current password is wrong"),
                      ({"current": "current", "new": "abcdefgh1", "again": "other"}, "repeat differ"),
                      ({"current": "", "new": "abcdefgh1", "again": "abcdefgh1"}, "Type your current password"),
                      ({"current": "current", "new": "short", "again": "short"}, "policy refuses")):
        st, loc, page = post("/account/password", form)
        # covers: web:post.account.password -
        check(f"--as none: the password refused ({why}), said, nothing changed; no password in the address",
              loc == "/account" and why in flash(page) and "abcdefgh1" not in loc, (loc, flash(page)))
    st, loc, page = post("/account/password", {"current": "current", "new": "abcdefgh1", "again": "abcdefgh1"})
    # covers: web:post.account.password +
    check("--as none: the password changed at once (never pending), their other sessions signed out, said",
          loc == "/account" and "Your password is changed" in flash(page) and "change pending" not in page,
          flash(page))
    page = get("/account/groups")
    check("--as none: Groups I manage: each group, its members, the forms its controls allow (visitors: add only)",
          "lab-users" in page and "visitors" in page and page.count('value="remove"') == 1, page[-2500:])
    st, loc, page = post("/account/groups/lab-users/members", {"action": "add", "member": "dana"})
    # covers: web:post.account.groups.*.members +
    check("--as none: a member added: held for My account's Apply, said, the top bar counts it",
          loc == "/account/groups" and "Waiting for Apply: Add dana to group lab-users" in flash(page)
          and "<strong>1 change pending</strong>" in page and "dana" not in page.split("<h2>lab-users", 1)[1][:400],
          flash(page))
    st, loc, page = post("/changes/account/apply", {})
    check("--as none: Apply on My account: done, in their own queue; dana is a member",
          loc == "/changes/account" and "Add dana to group lab-users" in page and "done" in page
          and "dana" in get("/account/groups"), page[-2000:])
    st, loc, page = post("/account/groups/visitors/members", {"action": "remove", "member": "sam"})
    st, loc, page = post("/changes/account/apply", {})
    # covers: web:post.account.groups.*.members -
    check("--as none: a removal its controls do not allow: refused at Apply, said in the queue, still pending",
          "lets its managers add only" in page and "Apply 1 change" in page, page[-2000:])
    post("/changes/account/discard", {})
    st, loc, page = post("/account/groups/nosuch/members", {"action": "add", "member": "dana"})
    check("--as none: a group that is not there: refused when held, said, nothing pending",
          "change pending" not in page and "no group nosuch" in flash(page), flash(page))
    for path in ("/dns/zones", "/directory/people", "/directory/people/jim", "/directory/people/_new", "/directory",
                 "/audit", "/overview/doctor", "/changes/people"):
        # covers: web:get.directory -
        check(f"--as none: {path} refused (403)", req("GET", path)[0] == 403)

prod = views.overview({"user": "u", "csrf": "x", "version": {"version": "1", "build": ""}}, [])
check("production pages never show the banner", "DEV PREVIEW" not in prod)
# every production file of the server: src/webui/ but the preview's folder, and its entry point src/ux/web/server.py
prod_files = [os.path.join(d, f) for d, _, fs in os.walk(WEBUI) for f in fs if f.endswith(".py")
              and "devpreview" not in d and "__pycache__" not in d] + [os.path.join(UX_WEB, "server.py")]
src = "".join(open(p).read() for p in prod_files)
check(f"the production server has no dev switch ({len(prod_files)} files): never imports the preview",
      len(prod_files) > 30 and "import devserver" not in src and "webui.devpreview" not in src
      and "devpreview import" not in src and '"dev"' not in src and "DEV" not in src)
check("dev server listens on 127.0.0.1 unless told otherwise",
      'default="127.0.0.1"' in open(os.path.join(UX_WEB, "devserver.py")).read())
# --- the session's end on the page (manual 1.8.2): ?session=<seconds> shows it soon in the preview
with serve():
    page = get("/dns/zones?session=75")
    fallback = (re.search(r"<noscript>(.*?)</noscript>", page, re.S) or [None, ""])[1]
    check("a page with a session to end, without script: it leaves itself two seconds after the end, for the page "
          "that was open, and its warning is timed by a stylesheet (a minute before)",
          '<meta http-equiv="refresh" content="77;url=/session/ended?next=/dns/zones%3Fsession%3D75">' in fallback
          and 'href="/static/timer.css?warn=15&amp;shown=60"' in fallback and page.count("http-equiv") == 1
          and page.count("timer.css") == 1, page[:700])
    check("...with script: the console's one file, and the banner carries what it needs (the end, the warning's "
          "length, the idle limit, the longest life, where to go at the end)",
          '<script src="/static/session.js" defer></script>' in page
          and 'data-left="75" data-warn-for="60" data-idle="75" data-to-max="28800" '
              'data-ended="/session/ended?next=/dns/zones%3Fsession%3D75"' in page, page[:3500])
    check("...the warning offers to stay signed in on this page; the text for the longest life is there, hidden",
          'class="session-warn" role="alert"' in page and 'data-by="idle"><p>' in page and 'data-by="max" hidden>' in page
          and 'You will be signed out in <span class="session-count">one minute</span>' in page
          and 'action="/session/keep"' in page and 'name="next" value="/dns/zones?session=75"' in page, page[:3500])
    page = get("/dns/zones?session=40&by=max")
    check("a session at its longest life: the warning says it cannot be put off, and offers no button",
          'Your session ends in <span class="session-count">40 seconds</span>' in page and "8 hours at most" in page
          and 'data-by="idle" hidden>' in page and 'data-by="max"><p>' in page and 'data-to-max="40"' in page
          and 'content="42;url=/session/ended' in page, page[:3500])
    page = get("/dns/zones")
    check("negative: a page without a session's end (the preview has no sign-in) carries no timer and no warning",
          "/session/ended" not in page and "session-warn" not in page and "timer.css" not in page
          and "<script" not in page, page[:500])
    st, loc, csp, body = req("GET", "/static/timer.css?warn=15&shown=60")
    check("the timed stylesheet", st == 200 and ".session-warn{animation-delay:15s}" in body, (st, body))
    st, loc, page = post("/session/keep", {"next": "/dns/zones"})
    check("Stay signed in, without script, loads the page again", st == 303 and loc == "/dns/zones", (st, loc))
    st, loc, page = post("/session/keep", {"next": "/dns/zones", "quiet": "1"})
    check("Stay signed in, asked by the script: nothing to load (204), so the page stays as it is",
          st == 204 and not loc and page == "", (st, loc, page))
    st, loc, csp, body = req("GET", "/static/session.js")
    check("the console's one script: it talks only to /session/keep, by the banner's own form, and evaluates nothing",
          st == 200 and "form.action" in body and "fetch(" in body and body.count("fetch(") == 1
          and not re.search(r"\beval\(|new Function|innerHTML|document\.write|https?://", body), (st, body[:200]))
    st, loc, page = post("/session/keep", {"next": "https://evil.test/"})
    check("negative: Stay signed in never goes to another site", st == 303 and loc == "/", (st, loc))
    st, loc, csp, body = req("GET", "/session/ended?next=/dns/zones")
    check("the page a closed window shows: no frame, no data, the way back", st == 200
          and "This window was closed" in body and 'href="/dns/zones"' in body and '<nav class="side"' not in body, body)
    css = get("/static/app.css")
    check("the warning is hidden until its time and needs no script (an animation shows it); the script shows it itself",
          ".session-warn{visibility:hidden" in css and "@keyframes session-warn{to{visibility:visible}}" in css
          and ".session-warn.session-on{visibility:visible}" in css, "")

sys.exit(1 if FAILED else 0)
