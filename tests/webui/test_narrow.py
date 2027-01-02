#!/usr/bin/env python3
"""Every console page at a phone's width (manual 1.8.6.9): nothing wider than the screen, the top bar's menus (the
site selector's nested list, 1.8.6.12; the person's menu) open on each. Then at a desktop's width (1366 px), the
layout audit's checks (2.3.8.4.3, 1.8.8.6): nothing but fields in a field grid, a form's buttons a row of their own,
no boxes overlapping or touching, nothing scrolling sideways. The dev preview serves the production pages; headless Chromium in the test browser image (decision 2.1.8.15: the pinned Debian base and Debian's
own chromium package, driven over its DevTools pipe by narrow_probe.py) opens each at 375 px and measures it. Needs
Docker; the image, its container and the preview's port are this run's own (manual 3.1.2.6) and removed after.

    python3 tests/webui/test_narrow.py
"""
import contextlib
import json
import os
import subprocess
import sys
import time
import urllib.request

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(REPO, "tests", "common"))
import test_run as testrun  # noqa: E402
IMAGE, NAME = "fabric/webui-browser:" + testrun.name("test"), testrun.name("cnarrow")
PORT = testrun.port(18790)
WIDTH, DESKTOP = 375, 1366
DEBIAN = subprocess.run([sys.executable, os.path.join(REPO, "tests", "image_ref.py"), "debian"], capture_output=True,
                        text=True, check=True).stdout.strip()
DOCKERFILE = f"""FROM {DEBIAN}
RUN apt-get update && apt-get install -y --no-install-recommends chromium python3 fonts-dejavu-core \\
    && rm -rf /var/lib/apt/lists/*
RUN useradd -m probe
USER probe
"""
# every page of the navigation, a detail page of each kind, and the pages a form leads to
PAGES = ["/", "/overview/doctor", "/overview/updates", "/audit", "/dns/zones", "/dns/zones?zone=iot.home.arpa",
         "/dns/zones?view=reverse", "/dns/zones?view=tsig", "/dns/zones?view=key&key=npm-certbot",
         "/dns/zones?view=newkey&mode=acme&zone=home.arpa", "/dns/zones?view=newkey&mode=custom",
         "/dns/zones?view=landing", "/dns-filter",
         "/dns-filter?view=lists", "/dns-filter?view=rules", "/dns-filter?view=groups", "/dns-filter?view=querylog", "/dns-filter?view=settings",
         "/kea", "/networks", "/networks?vlan=20", "/networks?subnet=iot",
         "/networks?subnet=iot&address=10.1.20.150", "/networks?view=new-vlan", "/networks/scan",
         "/networks/rules",
         "/networks/options", "/networks/options?target=subnet:iot",
         "/pki", "/pki?view=sign", "/pki?view=issue", "/pki?view=inspect", "/pki?view=convert",
         "/pki?view=issued", "/pki/acme", "/directory", "/directory/people", "/directory/people/jim",
         "/directory/people/lee", "/directory/people/_new", "/directory/groups", "/directory/groups/lab-users",
         "/directory/groups/_new", "/directory/policies", "/directory/policies/sudo", "/directory/computers",
         "/directory/computers/host-1", "/directory/computers/_groups", "/directory/ous", "/directory/ous?ou=people/staff",
         "/directory/access", "/directory/access/lan-helpdesk", "/directory/access/_new?template=helpdesk",
         "/directory/kerberos", "/8021x/devices/_new",
         "/8021x/roles/_new", "/8021x/roles/trusted", "/8021x/clients/_new", "/8021x/clients/ap-hall",
         "/8021x/people/_new", "/8021x/people/staff", "/pki/issued/5a1c0e", "/pki/acme/acme-nas",
         "/secrets/method?slot=local", "/dns/zones?view=new", "/dns/zones?view=key&key=npm-certbot",
         "/directory/policies/gpo?match=example", "/8021x", "/8021x/decisions", "/8021x/guides?view=switches",
         "/8021x/guides?view=windows", "/8021x/devices", "/8021x/devices/jims-laptop", "/8021x/roles",
         "/8021x/roles/iot", "/apps", "/secrets", "/secrets/unlock", "/secrets/disk", "/secrets/secrets",
         "/secrets/add-security-key", "/settings", "/settings/sign-in", "/preview/denied",
         "/account", "/account/groups", "/changes/people", "/directory/tree", "/directory/tree?ou=people",
         "/directory/tree?ou=people&move=person%3Ajim", "/settings?step=memory", "/settings?step=review",
         "/theme", "/theme?for=site&mode=dark"]
FAILED = 0


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {str(detail)[:1500]}"))


@contextlib.contextmanager
def preview():
    proc = subprocess.Popen([sys.executable, os.path.join(REPO, "src", "ux", "web", "devserver.py"), "--port",
                             str(PORT)], stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
    try:
        for _ in range(150):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{PORT}/static/app.css", timeout=2)
                break
            except OSError:
                time.sleep(0.1)
        yield
    finally:
        proc.terminate()
        proc.wait(timeout=5)


build = subprocess.run(["docker", "build", "-q", "-t", IMAGE, "-"], input=DOCKERFILE, text=True,
                       capture_output=True)
check("the test browser image builds (pinned Debian, Debian's chromium)", build.returncode == 0, build.stderr[-800:])
if build.returncode:
    sys.exit(1)


def probe(width):
    """Every page measured at one width: the probe's JSON rows, and stderr for a failure's detail."""
    run = subprocess.run(["docker", "run", "--rm", "--name", NAME, *testrun.labels(), "--network", "host", "--memory", "1g",
                          "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                          "-v", f"{HERE}:/probe:ro", IMAGE, "python3", "/probe/narrow_probe.py", str(width)]
                         + [f"http://127.0.0.1:{PORT}{p}" for p in PAGES],
                         capture_output=True, text=True, timeout=600)
    return [json.loads(ln) for ln in run.stdout.splitlines() if ln.startswith("{")], run


try:
    with preview():
        rows, run = probe(WIDTH)
        desk, drun = probe(DESKTOP)
    check(f"Chromium measured every page ({len(PAGES)})", len(rows) == len(PAGES) and not any("error" in r for r in rows),
          [r for r in rows if "error" in r] or run.stderr[-800:])
    bad = {r["url"].split(str(PORT), 1)[1]: r for r in rows if r.get("status") not in (200, 403)}
    check("every page answered (200; the refused sign-in's preview 403)", not bad, bad)
    wide = {r["url"].split(str(PORT), 1)[1]: (r.get("scroll_width"), r.get("wide"))
            for r in rows if r.get("scroll_width", 0) > WIDTH or r.get("wide")}
    check(f"at {WIDTH} px nothing is wider than the screen on any page (scrollWidth; no element past the edge, nor scrolling inside a card)",
          not wide, json.dumps(wide, indent=1))
    check(f"at {DESKTOP} px Chromium measured every page ({len(PAGES)})",
          len(desk) == len(PAGES) and not any("error" in r for r in desk),
          [r for r in desk if "error" in r] or drun.stderr[-800:])
    for key, words in (("strays", "nothing but fields in a field grid (no heading, paragraph, list or table among them)"),
                       ("lone", "a form's buttons are a row of their own, the full width (never one grid cell)"),
                       ("overlaps", "no boxes overlapping"),
                       ("touching", "no boxes touching: space between one and the next")):
        found = {r["url"].split(str(PORT), 1)[1]: r[key] for r in desk if r.get(key)}
        check(f"at {DESKTOP} px on every page: {words}", not found, json.dumps(found, indent=1))
    side = {r["url"].split(str(PORT), 1)[1]: (r.get("scroll_width"), r.get("wide"))
            for r in desk if r.get("scroll_width", 0) > DESKTOP or r.get("wide")}
    check(f"at {DESKTOP} px nothing scrolls sideways on any page", not side, json.dumps(side, indent=1))
finally:
    testrun.remove("container", NAME)      # this run's only
    subprocess.run(["docker", "rmi", IMAGE], capture_output=True)
sys.exit(1 if FAILED else 0)
