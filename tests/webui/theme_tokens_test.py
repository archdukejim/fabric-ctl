#!/usr/bin/env python3
"""The theme's colours (manual 1.4.2.NEW-hosted-pages): the console's app.css and the other pages' theme.css name the same
30 colours with the same values, light and dark, and the look beside theme.css names none of its own.

    python3 tests/webui/theme_tokens_test.py
"""
import os
import re
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FAILED = 0


def check(name, ok, detail=""):
    global FAILED
    FAILED += not ok
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  -> {str(detail)[:400]}"))


def text(path):
    with open(os.path.join(REPO, path), encoding="utf-8") as f:
        return re.sub(r"/\*.*?\*/", "", f.read(), flags=re.S)


def tokens(css):
    """The light and the dark colours a stylesheet sets, each {name: value}."""
    dark = css.index("prefers-color-scheme:dark")
    first = css.index(":root{")
    return tuple(dict(re.findall(r"--([a-z0-9-]+):(#[0-9a-f]{6})\b", css[a:css.index("}", a)])) for a in (first, dark))


console, pages = tokens(text("static/webui-app/app.css")), tokens(text("static/setup-site/theme.css"))
check("positive: 30 colours, the same names light and dark", len(pages[0]) == 30 and set(pages[0]) == set(pages[1]),
      (len(pages[0]), set(pages[0]) ^ set(pages[1])))
check("positive: the console and the other pages have the same colours", console == pages,
      [(k, console[m].get(k), pages[m].get(k)) for m in (0, 1) for k in console[m] if console[m][k] != pages[m].get(k)])
for path in ("static/setup-site/site.css", "static/nginx/style.css"):
    css = text(path)
    used = set(re.findall(r"var\(--([a-z0-9-]+)\)", css))
    check(f"negative: {path} names no colour of its own and none the theme lacks",
          not re.search(r"#[0-9a-fA-F]{3,8}\b(?=[;\s)])", css) and used <= set(pages[0]), used - set(pages[0]))

print(f"\n{'all passed' if not FAILED else f'{FAILED} failed'}")
sys.exit(1 if FAILED else 0)
