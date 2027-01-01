#!/usr/bin/env python3
"""The session's end on the page (manual 1.8.2): the production handler served over HTTP with a session put in its
state (no sign-in: Keycloak and the agent are not asked by these routes), an idle limit of two seconds, and the
clock left to run. When the timer's values are right; the warning's stylesheet; "Stay signed in" counts as use and
goes nowhere but this console; a page whose timer ran out goes to the sign-in once the session has ended, drops it,
and never keeps a session alive by asking.

    python3 tests/webui/session_end_test.py
"""
import http.client
import os
import sys
import threading
import time
import urllib.parse
from http.server import ThreadingHTTPServer

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[0:0] = [os.path.join(REPO, "src")]
from webui.app_state import App  # noqa: E402
from webui.constants import NO_CERT, SESSION_COOKIE  # noqa: E402
from webui.handler import Handler  # noqa: E402
from webui.httpio.local_path import local_path  # noqa: E402
from webui.session.find_session import find_session  # noqa: E402
from webui.session.session_ends import session_ends  # noqa: E402
from webui.views import timer_css  # noqa: E402
from webui.views.render_page import render_page  # noqa: E402

FAILED = 0
IDLE = 2
ORIGIN = "https://console.test"


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {str(detail)[:400]}"))


# --- when a session ends, for the page
e = session_ends(900, 28800, 1000, 1000)
check("a fresh session ends by its idle limit: 900 s left, the warning at 840 s for 60 s",
      (e["left"], e["by"], e["warn"], e["shown"], e["minutes"], e["hours"]) == (900, "idle", 840, 60, 15, "8"), e)
e = session_ends(900, 28800, 1000, 1000 + 28800 - 300)
check("near its longest life a session ends by that instead: 300 s left, the warning at 240 s",
      (e["left"], e["by"], e["warn"], e["shown"]) == (300, "max", 240, 60), e)
e = session_ends(900, 28800, 1000, 1000 + 28800 - 20)
check("under a minute left: the warning shows at once, for what is left", (e["warn"], e["shown"]) == (0, 20), e)
e = session_ends(900, 28800, 1000, 1000 + 40000)
check("negative: past its longest life nothing is left (never a negative time)", (e["left"], e["warn"]) == (0, 0), e)
e = session_ends(30, 28800, 1000, 1000)
check("an idle limit under a minute: the warning shows at once", (e["warn"], e["shown"], e["minutes"]) == (0, 30, 1), e)

css = timer_css({"warn": "840", "shown": "60"})
check("the warning's stylesheet carries the two times", "animation-delay:840s" in css
      and "animation-duration:60s" in css, css)
css = timer_css({"warn": "1;} body{display:none", "shown": "-5"})
check("negative: a time that is not a number is never written into the stylesheet (the warning a week away)",
      "display" not in css and "animation-delay:604800s" in css and "animation-duration:0s" in css, css)

check("a local path is kept", local_path("/dns/zones?view=a") == "/dns/zones?view=a")
for bad in ("https://evil.test/", "//evil.test/", "/\\evil.test", "dns", "", None, ["/a"], "/a\r\nSet-Cookie: x=1"):
    check(f"negative: {bad!r} is not a path of this console", local_path(bad) == "/", local_path(bad))

# --- the production handler, a session in its state
app = App.__new__(App)
app.cfg, app.public_url, app.sso_origin, app.client_cert, app.issuer_dn = {}, ORIGIN, "https://sso.test", False, None
app.idle, app.max_age, app.sessions, app.pending, app.lock = IDLE, 3600, {}, {}, threading.Lock()
Handler.app = app
Handler.log_message = lambda self, fmt, *args: None
server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()


def session(sid, age=0):
    now = time.time()
    app.sessions[sid] = {"user": "alice", "fp": NO_CERT["fp"], "csrf": "tok-" + sid, "id_token": "t",
                         "refresh_token": "r", "perms": [], "exp": now + 3600, "created": now - age, "last": now,
                         "auth_at": now}


def req(method, path, sid=None, form=None, origin=ORIGIN):
    c = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=10)
    headers = {"Cookie": f"{SESSION_COOKIE}={sid}"} if sid else {}
    body = None
    if form is not None:
        body = urllib.parse.urlencode(form)
        headers.update({"Content-Type": "application/x-www-form-urlencoded", "Origin": origin})
    c.request(method, path, body=body, headers=headers)
    r = c.getresponse()
    return r.status, r.getheader("Location"), r.read().decode(), dict(r.getheaders())


session("one")
found = find_session(app, {"Cookie": f"{SESSION_COOKIE}=one"}, NO_CERT)
check("a session found says when it ends, for the page", found and found["ends"]["left"] == IDLE
      and found["ends"]["by"] == "idle", found and found.get("ends"))

st, loc, body, hd = req("GET", "/static/timer.css?warn=5&shown=60")
check("the stylesheet needs no session, and is a stylesheet", st == 200
      and hd.get("Content-Type", "").startswith("text/css") and "animation-delay:5s" in body, (st, hd, body))

app.sessions["one"]["last"] -= 1
before = app.sessions["one"]["last"]
st, loc, body, _ = req("GET", "/session/ended?next=/dns/zones", "one")
check("a window whose timer ran out, the session still in use: a page with no data and the way back",
      st == 200 and "This window was closed" in body and 'href="/dns/zones"' in body and "alice" not in body, body)
check("negative: asking does not count as use (a window left open never keeps a session alive)",
      app.sessions["one"]["last"] == before, (app.sessions["one"]["last"], before))
st, loc, body, _ = req("GET", "/session/ended?next=https://evil.test/", "one")
check("negative: the way back is never another site", st == 200 and 'href="/"' in body and "evil" not in body, body)

# covers: web:post.session.keep +
st, loc, body, _ = req("POST", "/session/keep", "one", {"csrf": "tok-one", "next": "/dns/zones?view=a"})
check("Stay signed in: back to the page, and it counted as use",
      st == 303 and loc == "/dns/zones?view=a" and app.sessions["one"]["last"] > before, (st, loc))
st, loc, body, _ = req("POST", "/session/keep", "one", {"csrf": "tok-one", "next": "//evil.test/"})
check("negative: Stay signed in goes to / when asked for another site", st == 303 and loc == "/", (st, loc))
app.sessions["one"]["last"] -= 1
before = app.sessions["one"]["last"]
st, loc, body, hd = req("POST", "/session/keep", "one", {"csrf": "tok-one", "next": "/dns", "quiet": "1"})
check("Stay signed in, asked by the page's script: 204 with nothing to load, and it counted as use",
      st == 204 and not loc and body == "" and app.sessions["one"]["last"] > before, (st, loc, body))
check("the policy lets scripts come from the console itself only, and talk to it only",
      "script-src 'self'" in hd.get("Content-Security-Policy", "")
      and "connect-src 'self'" in hd.get("Content-Security-Policy", "")
      and "unsafe" not in hd.get("Content-Security-Policy", ""), hd.get("Content-Security-Policy"))
st, loc, body, hd = req("GET", "/static/session.js")
check("the console's one script needs no session, and is a script",
      st == 200 and hd.get("Content-Type", "").startswith("text/javascript") and "session-warn" in body, (st, hd))
# covers: web:post.session.keep -
st, loc, body, _ = req("POST", "/session/keep", "one", {"csrf": "wrong", "next": "/dns"})
check("negative: Stay signed in with a wrong token is refused (403)", st == 403 and "CSRF check failed" in body, st)
st, loc, body, _ = req("POST", "/session/keep", "one", {"csrf": "tok-one", "next": "/dns"}, origin="https://evil.test")
check("negative: ...and from another site's page (403)", st == 403, st)
st, loc, body, _ = req("POST", "/session/keep", None, {"csrf": "tok-one", "next": "/dns"})
check("negative: ...and without a session it goes to the sign-in", st == 303 and loc == "/login", (st, loc))
st, loc, body, _ = req("POST", "/session/keep", "one", {"csrf": "wrong", "next": "/dns", "quiet": "1"})
check("negative: the script's asking with a wrong token is refused (403)", st == 403, st)
st, loc, body, _ = req("POST", "/session/keep", None, {"csrf": "tok-one", "next": "/dns", "quiet": "1"})
check("negative: the script's asking without a session is not a 204 (the script then leaves the page)",
      st == 303 and loc == "/login", (st, loc))

time.sleep(IDLE + 0.6)                   # nothing is done: the session ends
st, loc, body, _ = req("GET", "/session/ended?next=/dns/zones%3Fview%3Da", "one")
check("the timer ran out and the session has ended: to the sign-in, coming back to the page afterwards",
      st == 303 and loc == "/login?next=%2Fdns%2Fzones%3Fview%3Da" and body == "", (st, loc, body))
check("...and the ended session is dropped", "one" not in app.sessions, list(app.sessions))
st, loc, body, _ = req("POST", "/session/keep", "one", {"csrf": "tok-one", "next": "/dns"})
check("negative: Stay signed in after the end does not bring the session back", st == 303 and loc == "/login"
      and "one" not in app.sessions, (st, loc))

session("old", age=3601)
st, loc, body, _ = req("GET", "/session/ended", "old")
check("a session past its longest life: to the sign-in, whatever its use", st == 303 and loc == "/login?next=%2F"
      and "old" not in app.sessions, (st, loc))
st, loc, body, _ = req("GET", "/session/ended?next=/dns")
check("negative: no session at all: to the sign-in", st == 303 and loc == "/login?next=%2Fdns", (st, loc))

# --- a page that reloads itself keeps its own refresh: a browser obeys only the first one in a page
ctx = {"user": "alice", "csrf": "t", "perms": [], "version": "0", "session": session_ends(900, 28800, 1000, 1000)}
job = {"id": "j1", "kind": "backup", "state": "running", "log": [], "result": None, "started": 1000, "by": "alice"}
running = render_page("job", ctx=ctx, job=job)
check("a page that reloads itself has one refresh, its own (or it would stop updating), and still the warning",
      running.count('http-equiv="refresh"') == 1 and '<meta http-equiv="refresh" content="2">' in running
      and "/static/timer.css?warn=840" in running and 'class="session-warn"' in running, running[:700])
done = render_page("job", ctx=ctx, job=dict(job, state="done"))
check("...and once it stops reloading, the session's end leaves the page as on any other",
      done.count('http-equiv="refresh"') == 1 and 'content="902;url=/session/ended?next=' in done, done[:700])
check("negative: a page with no session has no refresh and no warning",
      "http-equiv" not in render_page("ended", back="/") and "session-warn" not in render_page("ended", back="/"))

server.shutdown()
print("\nall passed" if not FAILED else f"\n{FAILED} FAILED")
sys.exit(1 if FAILED else 0)
