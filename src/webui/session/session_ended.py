import time
import urllib.parse

from webui.constants import SESSION_COOKIE
from webui.httpio.local_path import local_path
from webui.httpio.read_cookie import read_cookie
from webui.views import ended_page


def session_ended(h, query):
    """Purpose: where a page goes when its own timer runs out (GET /session/ended, manual 1.8.2): nothing of the page
             stays on the screen. A session that has ended is dropped and the browser goes to the sign-in; one still
             in use in another window is left alone, and this window shows a page with no data and a way back.
    Inputs:  h — the request handler (app, headers, redirect, send); query — dict: next, the page that was open.
    Returns: None; 303 to /login?next=<the page> when the session is gone or has ended, else 200 with the page that
             says this window was closed.
    Fails:   as h.send.
    Feeds:   handler.Handler.handle_request (before the session gate: this request never counts as use).
    Notes:   It never puts the session's end off: a window left open must not keep a session alive by itself."""
    app = h.app
    back = local_path(query.get("next"))
    sid = read_cookie(h.headers, SESSION_COOKIE)
    now = time.time()
    with app.lock:
        s = app.sessions.get(sid) if sid else None
        if s and (now - s["last"] > app.idle or now - s["created"] > app.max_age):
            del app.sessions[sid]
            s = None
    if s is None:
        return h.redirect("/login?" + urllib.parse.urlencode({"next": back}))
    h.send(200, ended_page(back, max(1, round(app.idle / 60))))
