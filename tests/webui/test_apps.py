#!/usr/bin/env python3
"""The console's Web server · Proxied apps page in the dev preview (manual 1.8.10.12): the list with each app's state,
an app's page with its settings and the nginx file fabric renders for it; an add, a change, a disable and a remove,
each held for the page's Apply and applied; the refusals (an upstream that is one of fabric's own containers, one on
loopback, an app not there); the page read-only (every form greyed, a post refused) to an auditor, and refused to
someone without proxy:read. The real agent's side is tests/sandbox/run.sh (the routes and the Apply on a running
install) and tests/proxy/nginx_apps_check.py (the rendered files in real nginx).

    python3 tests/webui/test_apps.py
"""
import contextlib
import http.client
import os
import re
import subprocess
import sys
import time
import urllib.parse

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
UX_WEB = os.path.join(REPO, "src", "ux", "web")
sys.path.insert(0, os.path.join(REPO, "tests", "common"))
from live_forms import greyed, live_forms  # noqa: E402

PORT = int(os.environ.get("WEBUI_DEV_PORT", "18925"))
START_WAIT = 60
FAILED = 0


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {str(detail)[:400]}"))


def req(method, path, form=None):
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=20)
    body = urllib.parse.urlencode(form) if form is not None else None
    c.request(method, path, body=body, headers={"Content-Type": "application/x-www-form-urlencoded"} if body else {})
    r = c.getresponse()
    return r.status, r.getheader("Location"), r.read().decode()


def get(path):
    return req("GET", path)[2]


def post(path, form=None):
    """POST a form as a browser does, following a 303: (status, location, the page shown after it)."""
    st, loc, page = req("POST", path, {"csrf": "dev", **(form or {})})
    if st == 303 and loc:
        page = get(loc)
    return st, loc or "", page


def flash(page):
    m = re.search(r'<p class="flash (ok|bad)" role="(?:status|alert)">(.*?)</p>', page, re.S)
    return (m.group(1) + ": " + m.group(2).replace("&#39;", "'")) if m else ""


def apply():
    """The page's Apply, then its Review read back."""
    post("/changes/apps/apply")
    for _ in range(50):
        page = get("/changes/apps")
        if "running" not in page.split("Queue", 1)[-1][:600]:
            return page
        time.sleep(0.1)
    return page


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
                    raise SystemExit(f"the dev server did not answer on {PORT}: {proc.communicate(timeout=5)[0][-1500:]}")
                time.sleep(0.1)
        yield
    finally:
        proc.terminate()
        proc.wait(timeout=5)


APP = {"name": "gitea", "host": "gitea", "port": "3000", "scheme": "http", "sign_in": "on", "groups": "",
       "websockets": "on", "max_body": "16m", "rate": "10", "burst": "50", "custom": ""}

with serve():
    st, _, page = req("GET", "/apps")
    # covers: web:get.apps +
    check("the list: each app with its name, state and upstream; the Web server entry in the navigation",
          st == 200 and "grafana.lan.example" in page and "wiki.lan.example" in page and "old-blog" in page
          and 'href="/apps"' in page and 'action="/apps/_new"' in page, page[-2500:])
    st, _, page = req("GET", "/apps/grafana")
    # covers: web:get.apps.* +
    check("an app's page: its settings in the form, the nginx file fabric renders for it with its custom section",
          st == 200 and 'value="grafana"' in page and "server_name grafana.lan.example;" in page
          and "location /api/ {" in page and "proxy_read_timeout 120s;" in page, page[-2500:])
    home = get("/")
    check("the Overview: a tile per app with its state, linked to its page (1.8.10.13)",
          "<h2>Proxied apps</h2>" in home and 'href="/apps/grafana"' in home and 'aria-label="down"' in home
          and "wiki.lan.example" in home, home[-3000:])
    # covers: web:get.apps.* -
    check("negative: an app that is not there is 404, and so is a longer address",
          req("GET", "/apps/nope")[0] == 404 and req("GET", "/apps/grafana/x")[0] == 404)

    # covers: web:post.apps._new -
    st, loc, page = post("/apps/_new", {**APP, "host": "keycloak"})
    check("negative: an add whose upstream is one of fabric's own containers is refused, saying why, nothing held",
          flash(page).startswith("bad:") and "keycloak" in flash(page) and "pending" not in get("/apps"), flash(page))
    st, loc, page = post("/apps/_new", {**APP, "host": "127.0.0.1"})
    check("negative: ...and one on loopback", flash(page).startswith("bad:"), flash(page))
    # covers: web:post.apps._new +
    st, loc, page = post("/apps/_new", APP)
    check("an add is held for the page's Apply", "Waiting for Apply: Add proxied app gitea (gitea:3000)"
          in flash(page), flash(page))
    review = apply()
    check("...applied: the add and the page's own row (nginx tested, reloaded, checked) done, the app listed",
          "Add proxied app gitea" in review and "Put the apps in front of nginx" in review
          and "gitea.lan.example" in get("/apps"), review[-2000:])

    # covers: web:post.apps.* +
    st, loc, page = post("/apps/gitea", {**APP, "max_body": "64m"})
    check("a change is held", "Waiting for Apply: Change proxied app gitea" in flash(page), flash(page))
    apply()
    check("...applied: the app's page shows it, and so does the file nginx gets",
          "client_max_body_size 64m;" in get("/apps/gitea"), get("/apps/gitea")[-2000:])
    # covers: web:post.apps.* -
    st, loc, page = post("/apps/gitea", {**APP, "port": "99999"})
    check("negative: a change with a port out of range is refused, saying why", flash(page).startswith("bad:"),
          flash(page))
    st, loc, page = post("/apps/nope", APP)
    check("negative: ...and a change of an app that is not there", flash(page).startswith("bad:")
          and "nope" in flash(page), flash(page))

    # covers: web:post.apps.*.* +
    st, loc, page = post("/apps/grafana/disable")
    check("a disable is held", "Waiting for Apply: Disable proxied app grafana" in flash(page), flash(page))
    apply()
    page = get("/apps/grafana")
    check("...applied: the app is disabled, its page offers Enable", 'action="/apps/grafana/enable"' in page,
          page[-2000:])
    st, loc, page = post("/apps/grafana/enable")
    check("an enable is held", "Waiting for Apply: Enable proxied app grafana" in flash(page), flash(page))
    # covers: web:post.apps.*.* -
    st, loc, page = post("/apps/nope/disable")
    check("negative: a disable of an app that is not there is refused", flash(page).startswith("bad:"), flash(page))
    check("negative: another action on an app is 404", req("POST", "/apps/grafana/nonsense", {"csrf": "dev"})[0] == 404)

    # covers: web:post.apps.*.delete +
    st, loc, page = post("/apps/old-blog/delete")
    check("a remove is held", "Waiting for Apply: Remove proxied app old-blog" in flash(page), flash(page))
    apply()
    check("...applied: the app is gone from the list", "old-blog" not in get("/apps"), get("/apps")[-2000:])
    # covers: web:post.apps.*.delete -
    st, loc, page = post("/apps/nope/delete")
    check("negative: a remove of an app that is not there is refused, saying so, nothing held",
          "no proxied app named nope" in flash(page) and "pending" not in get("/apps"), flash(page))

with serve("fabric-auditor"):
    page = get("/apps/wiki")
    check("an auditor (proxy:read): the list and an app's page with its file; every form greyed for proxy:write",
          "wiki.lan.example" in get("/apps") and "server_name wiki.lan.example;" in page
          and greyed(page, "proxy:write") and not live_forms(page) and not live_forms(get("/apps")),
          live_forms(page))
    st, loc, page = post("/apps/_new", APP)
    check("negative: an auditor's add is refused for proxy:write, nothing held",
          "proxy:write" in flash(page) and flash(page).startswith("bad:"), flash(page))

with serve("none"):
    # covers: web:get.apps -
    st, _, page = req("GET", "/apps")
    check("negative: someone without proxy:read is refused the page (403), and the navigation has no Web server",
          st == 403 and 'href="/apps"' not in page, (st, page[-1500:]))
    check("negative: ...nor any app on the Overview", "Proxied apps" not in get("/") and "grafana" not in get("/"))

print("FAILED" if FAILED else "all passed")
sys.exit(1 if FAILED else 0)
