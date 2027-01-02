#!/usr/bin/env python3
"""The theme builder in the dev preview (manual 1.8.6.16): the page, a palette, a main colour and what
follows it, one colour on its own, the other mode, a pair fixed, saved and back to the site's; the site's theme saved by
an administrator and refused to anyone else; and what is refused. The rules themselves are tests/theme/theme_test.py's.

    python3 tests/webui/test_theme.py
"""
import contextlib
import html
import http.client
import os
import re
import subprocess
import sys
import time
import urllib.parse

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "src"))
from fabriclib.theme.palettes import PALETTES  # noqa: E402
from webui.routes import theme_files  # noqa: E402
from webui.views.theme_css import theme_css  # noqa: E402

PORT = int(os.environ.get("WEBUI_DEV_PORT", "18965"))
START_WAIT = 60
FAILED = 0


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {str(detail)[:500]}"))


def req(method, path, form=None):
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=20)
    body = urllib.parse.urlencode(form) if form is not None else None
    c.request(method, path, body=body, headers={"Content-Type": "application/x-www-form-urlencoded"} if body else {})
    r = c.getresponse()
    out = r.status, r.getheader("Location") or "", r.read().decode()
    c.close()
    return out


@contextlib.contextmanager
def serve(bundle=None):
    global PORT
    PORT += 1
    args = [sys.executable, os.path.join(REPO, "src", "ux", "web", "devserver.py"), "--port", str(PORT)]
    proc = subprocess.Popen(args + (["--as", bundle] if bundle else []), stdout=subprocess.DEVNULL,
                            stderr=subprocess.STDOUT)
    try:
        end = time.time() + START_WAIT
        while True:
            try:
                req("GET", "/static/app.css")
                break
            except OSError:
                if proc.poll() is not None or time.time() >= end:
                    raise
                time.sleep(0.3)
        yield
    finally:
        proc.terminate()
        proc.wait(10)


def fields(page):
    """What the page's form sends as it stands, as a browser would."""
    form = page[page.index('action="/theme/change"'):page.index("<h2>Example</h2>")]
    out = dict(re.findall(r'<input type="(?:hidden|color)" name="([^"]+)" value="([^"]*)"', form))
    out["name"] = re.search(r'<input name="name" value="([^"]*)"', form)[1]
    for name, options in re.findall(r'<select name="([^"]+)".*?>(.*?)</select>', form, re.S):
        out[name] = re.search(r'value="([^"]+)" selected', options)[1]
    return out


def press(page, do, **changes):
    """Press one of the form's buttons with these changes made; (the page after, its message)."""
    status, where, _ = req("POST", "/theme/change", {**fields(page), **changes, "do": do})
    if status != 303:
        return status, ""
    after = req("GET", where)[2]
    said = re.search(r'<p class="flash (?:ok|bad)" role="(?:status|alert)">(.*?)</p>', after, re.S)
    return after, html.unescape(said[1]) if said else ""


def drawn(page):
    """The colours the page is drawn in: (the stylesheet's own, those of its safe parts)."""
    href = re.search(r'<link rel="stylesheet" href="(/theme/colours\.css[^"]*)"', page)[1].replace("&amp;", "&")
    css = req("GET", href)[2]
    own, _, safe = css.partition(".safe{")
    return tuple(dict(re.findall(r"--([a-z0-9-]+):(#[0-9a-f]{6})", part)) for part in (own, safe))


with serve():
    st, _, page = req("GET", "/theme")
    css = req("GET", "/static/app.css")[2]
    check("the Theme link opens in the device's own mode: one link for each, the other hidden",
          'class="btn in-light" href="/theme?mode=light"' in page and 'class="btn in-dark" href="/theme?mode=dark"' in page
          and "@media (prefers-color-scheme:dark){.in-light{display:none}.in-dark{display:inline-flex}}" in css, page[:200])
    first = fields(page)
    # covers: web:get.theme +
    check("the page: 30 colours, 21 that follow a main one, the six palettes, every pair readable",
          st == 200 and sum(k.startswith("c.") for k in first) == 30 and sum(k.startswith("f.") for k in first) == 21
          and all(f'value="palette:{p}"' in page for p in PALETTES) and "All 26 pairs pass in light and in dark" in page)
    check("...with no script and no inline style", not re.search(r"<script|style=|\son[a-z]+=", page))
    same, said = press(page, "preview")
    check("Preview with nothing changed: nothing to save", "Not saved" not in same and fields(same) == first)
    page, said = press(page, "palette:Harbor")
    check("a palette: shown, said as not saved, the page drawn in it", "Harbor is shown" in said and "Not saved" in page
          and drawn(page)[0] == PALETTES["Harbor"]["light"], said)
    # covers: web:post.theme.change +
    page, said = press(page, "preview", **{"c.accent1": "#8a2a86"})
    now = drawn(page)[0]
    check("a main colour: the button, the links and the symbol follow; the theme is the person's own now",
          now["button"] == now["symbol"] == "#8a2a86" and now["bg"] == PALETTES["Harbor"]["light"]["bg"]
          and fields(page)["name"] == "My harbor", now)
    page, said = press(page, "preview", **{"c.button": "#1b7a3a"})
    check("one colour on its own: it stays apart, and says so", drawn(page)[0]["button"] == "#1b7a3a"
          and fields(page)["f.button"] == "own" and fields(page)["f.link"] == "accent1")
    page, said = press(page, "preview", **{"f.button": "accent1"})
    check("...and follows again when chosen", drawn(page)[0]["button"] == "#8a2a86" and fields(page)["f.button"] == "accent1")
    page, said = press(page, "show:dark", name="Evening")
    check("the other mode: its colours, a matching accent, and what was typed kept", fields(page)["mode"] == "dark"
          and fields(page)["name"] == "Evening" and drawn(page)[0]["accent1"] not in ("#8a2a86", PALETTES["Harbor"]["dark"]["accent1"]))
    page, said = press(page, "preview", **{"c.text": "#33302c"})
    own, safe = drawn(page)
    check("an unreadable text: the pairs named, and the buttons that undo it still drawn in the first palette",
          "Text on the page: " in page and "should be 4.5:1" in page and own["text"] == "#33302c"
          and safe == PALETTES["Sandstone"]["dark"] and page.count('class="card themebar safe"') == 1)
    warned, said = press(page, "save")
    check("...saved all the same, with a warning", "Your theme is saved." in said and "hard to read" in said, said)
    page, said = press(warned, "fix:text:bg")
    check("Fix: that pair is readable", "Text on the page: " not in page)
    page, said = press(page, "save")
    kept = drawn(page)[0]
    other = req("GET", "/dns/zones")[2]
    css = req("GET", re.search(r'href="(/theme/colours\.css[^"]*)"', other)[1])[2]
    # covers: web:get.theme.colours.css +
    check("saved: every page of the console is drawn in it, light and dark", "Your theme is saved." in said
          and "Not saved" not in page and "prefers-color-scheme:dark" in css and f"--text:{kept['text']};" in css
          and ".safe" not in css, said)
    icon = re.search(r'<link rel="icon"[^>]*href="([^"]+)"', other)[1]
    st, _, svg = req("GET", icon)
    # covers: web:get.theme.icon.svg +
    check("...and the browser tab's icon is in its symbol's colours", st == 200 and icon.startswith("/theme/icon.svg?v=")
          and kept["symbol"] in svg, (icon, svg[:200]))
    for what, change in (("a word for a colour", {"c.accent1": "red"}), ("CSS behind a colour", {"c.bg": "#ffffff;}*{color:red"}),
                         ("a colour that is not the theme's", {"c.nope": "#000000"}), ("an empty name", {"name": " "}),
                         ("a name too long", {"name": "x" * 41}), ("following a colour that is not a main one", {"f.link": "button"})):
        after, said = press(page, "save", **change)
        check(f"negative: {what}: refused, saying why, nothing changed", said and "saved" not in said
              and drawn(after)[0] == kept and "Not saved" not in after, said)
    after, said = press(page, "palette:Army")
    check("negative: a palette that is not there: refused, naming those that are", "Sandstone" in said
          and drawn(after)[0] == kept, said)
    check("negative: a button that is not the page's: refused", press(page, "drop-everything")[0] == 404)
    page, said = press(page, "site")
    check("the site's theme again: the person's own is gone", "uses the site" in said
          and drawn(page)[0] == PALETTES["Sandstone"]["dark"], said)
    page = req("GET", "/theme?for=site")[2]
    page, said = press(page, "palette:Ember")
    mine = req("GET", "/theme")[2]
    check("the site's theme: a draft of it does not touch the person's own page", drawn(mine)[0] == PALETTES["Sandstone"]["light"]
          and "Not saved" in page)
    page, said = press(page, "save")
    check("an administrator saves the site's: a person with no theme of their own gets it", "The site's theme is saved." in said
          and drawn(req("GET", "/theme")[2])[0] == PALETTES["Ember"]["light"], said)

with serve("fabric-helpdesk"):
    page = req("GET", "/theme?for=site")[2]
    check("negative: anyone else sees the site's theme greyed, and who may change it",
          '<fieldset class="locked" disabled>' in page and "Only Directory Administrators" in page)
    after, said = press(page, "save", name="Mine", **{"c.accent1": "#8a2a86"})
    check("negative: ...and a form sent all the same is refused, the site's theme as it was",
          "Only Directory Administrators" in said and "saved" not in said
          and fields(req("GET", "/theme?for=site")[2])["name"] == "Sandstone", said)
    page, said = press(req("GET", "/theme")[2], "palette:Graphite")
    page, said = press(page, "save")
    check("positive: their own console's theme is theirs to change", "Your theme is saved." in said, said)

bad = {"light": {"bg": "#fff}*{color:red"}, "dark": {}}
for what, theme in (("a value that is not a colour", bad), ("a name that is not one", {"light": {"x:y": "#000000"}, "dark": {}})):
    try:
        theme_css(theme)
        refused = False
    except ValueError:
        refused = True
    # covers: web:get.theme.colours.css -
    check(f"negative: the console writes no stylesheet from {what}, whatever the agent sent", refused)

theme_files.actions.shown_theme = lambda: {"icon": "<svg xmlns=\"x\"><script>alert(1)</script></svg>"}
try:
    theme_files.theme_files(None, {}, "/theme/icon.svg", {})
    refused = False
except ValueError:
    refused = True
# covers: web:get.theme.icon.svg -
check("negative: nor serves an icon that is more than a drawing", refused)

print(f"\n{'all passed' if not FAILED else f'{FAILED} failed'}")
sys.exit(1 if FAILED else 0)
