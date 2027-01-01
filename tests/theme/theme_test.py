#!/usr/bin/env python3
"""A theme's rules (manual 1.8.6.NEW-modern-look): the palettes fabric ships, what follows a changed colour, the contrast
checks, and every refusal. cases.json holds 60 runs of edits with what each colour became in the mockup the owner approved
(Volume 2's assets/webui-theme/index.html), so the rules here are that mockup's.

    python3 tests/theme/theme_test.py
"""
import copy
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(REPO, "src"))
from fabriclib.common.errors import ValidationError  # noqa: E402
from fabriclib.theme.change_theme import change_theme  # noqa: E402
from fabriclib.theme.check_theme import check_theme  # noqa: E402
from fabriclib.theme.constants import KEYS, MAINS, MODES  # noqa: E402
from fabriclib.theme.contrast_checks import contrast_checks  # noqa: E402
from fabriclib.theme.new_theme import new_theme  # noqa: E402
from fabriclib.theme.palettes import DEFAULT, PALETTES  # noqa: E402
from fabriclib.theme.rules import RULES  # noqa: E402
from fabriclib.theme.theme_css import theme_css  # noqa: E402

FAILED = 0


def check(name, ok, detail=""):
    global FAILED
    FAILED += not ok
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  -> {str(detail)[:500]}"))


def refused(fn, *args, **kw):
    try:
        fn(*args, **kw)
        return ""
    except ValidationError as e:
        return str(e)


SAND = new_theme(DEFAULT)
check("positive: 30 colours, nine of them main, and every other one has a rule",
      len(KEYS) == 30 and len(MAINS) == 9 and set(KEYS) == set(MAINS) | set(RULES) and not set(MAINS) & set(RULES))
bad = [(p, m, c["what"], c["ratio"]) for p in PALETTES for m, rows in contrast_checks(new_theme(p)).items()
       for c in rows if not c["passes"]]
check("positive: every palette passes every contrast check, light and dark", not bad and len(PALETTES) == 6, bad)
check("positive: every palette is a whole theme", all(check_theme(new_theme(p)) == new_theme(p) for p in PALETTES))
with open(os.path.join(REPO, "static", "setup-site", "theme.css"), encoding="utf-8") as f:
    shipped = re.findall(r"--([a-z0-9-]+):(#[0-9a-f]{6})", f.read())
check("positive: the pages ship in the default palette",
      shipped == [(k, SAND[m][k]) for m in MODES for k in KEYS], shipped[:3])

with open(os.path.join(HERE, "cases.json"), encoding="utf-8") as f:
    cases = json.load(f)
wrong = []
for n, case in enumerate(cases):
    theme = new_theme(case["palette"])
    for step in case["steps"]:
        theme = change_theme(theme, **step)
    wrong += [(n, m, k, theme[m][k], "#" + want) for m in MODES for k, want in zip(KEYS, case[m].split())
              if theme[m][k] != "#" + want]
check(f"positive: {len(cases)} runs of edits give the approved mockup's colours exactly", not wrong and len(cases) == 60,
      wrong[:6])

blue = change_theme(SAND, "light", {"accent1": "#1F5FAE"})
check("positive: a main colour changes what follows it, and a matching shade in the other mode",
      blue["light"]["button"] == blue["light"]["link"] == "#1f5fae" and blue["dark"]["accent1"] != SAND["dark"]["accent1"]
      and blue["dark"]["button"] == blue["dark"]["accent1"] and blue["light"]["bg"] == SAND["light"]["bg"])
check("positive: a changed palette is the person's own, and keeps a name they gave",
      blue["name"] == "My sandstone" and change_theme(blue, "dark", name=" Jim's ")["name"] == "Jim's")
apart = change_theme(SAND, "light", {"button": "#8a3fa8"})
again = change_theme(apart, "light", {"accent1": "#1f5fae"})
check("positive: a colour set apart stays when its main colour changes; the other mode's still follows",
      again["light"]["button"] == "#8a3fa8" and again["dark"]["button"] == again["dark"]["accent1"]
      and again["follow"]["button"]["own"] == ["light"])
back = change_theme(again, "light", follow={"button": "accent1"})
check("positive: ...and follows again when told to", back["light"]["button"] == "#1f5fae" and not back["follow"]["button"]["own"])
both = change_theme(SAND, "light", {"accent1": "#1f5fae", "button": "#8a3fa8", "text": SAND["light"]["text"]},
                    follow={k: f["from"] for k, f in SAND["follow"].items()})
check("positive: one form with a main colour and one that follows it: both are as the form says, the rest untouched",
      both["light"]["button"] == "#8a3fa8" and both["light"]["link"] == "#1f5fae" and both["set"] == ["light:accent1"], both["set"])
check("positive: a form with nothing changed changes nothing", change_theme(
    SAND, "dark", dict(SAND["dark"]), follow={k: f["from"] for k, f in SAND["follow"].items()}) == SAND)
pale = change_theme(SAND, "light", {"text": "#c9c4bb"})
fails = [c for c in contrast_checks(pale)["light"] if not c["passes"]]
fixed = change_theme(pale, "light", fix=("text", "bg"))
check("positive: an unreadable pair is named, and one step fixes it", any(c["what"] == "Text on the page" for c in fails)
      and all(c["passes"] for c in contrast_checks(fixed)["light"] if c["what"] == "Text on the page"), fails)

css = theme_css(blue)
check("positive: the stylesheet sets the 30 names for light, and for dark where the device asks",
      css.count("--accent1:") == 2 and "@media (prefers-color-scheme:dark)" in css
      and re.sub(r"--[a-z0-9-]+:#[0-9a-f]{6};", "", css) ==
      ":root{color-scheme:light dark;}\n@media (prefers-color-scheme:dark){:root{color-scheme:light dark;}}\n", css[:200])
check("positive: one mode alone, for the theme page's example", theme_css(blue, "dark").count("--accent1:") == 1
      and blue["dark"]["accent1"] in theme_css(blue, "dark") and "@media" not in theme_css(blue, "dark"))

before = copy.deepcopy(SAND)
for what, value in (("a word", "red"), ("three digits", "#abc"), ("with opacity", "#0b625c80"), ("none", ""), ("no text", None),
                    ("CSS behind it", "#0b625c;}body{display:none"), ("an address", "url(//x.test)"), ("two lines", "#0b625c\n#")):
    why = refused(change_theme, SAND, "light", {"accent1": value})
    check(f"negative: no colour ({what}): refused, saying how to write one", "is not a colour" in why, why)
for what, fn in {
        "a colour the theme has not": lambda: change_theme(SAND, "light", {"accent9": "#000000"}),
        "a main colour told to follow": lambda: change_theme(SAND, "light", follow={"accent1": "text"}),
        "following a colour that is not a main one": lambda: change_theme(SAND, "light", follow={"button": "link"}),
        "a third mode": lambda: change_theme(SAND, "dusk", {"text": "#000000"}),
        "a pair that is not measured": lambda: change_theme(SAND, "light", fix=("text", "button")),
        "an empty name": lambda: change_theme(SAND, "light", name="  "),
        "a name of 41 characters": lambda: change_theme(SAND, "light", name="x" * 41),
        "a name with a line break": lambda: change_theme(SAND, "light", name="a\nb"),
        "a palette that is not there": lambda: new_theme("Army"),
        "no theme at all": lambda: check_theme(None),
        "a theme with more in it": lambda: check_theme({**SAND, "css": "x"}),
        "a theme short of a colour": lambda: theme_css({**SAND, "dark": {k: v for k, v in SAND["dark"].items() if k != "bad"}}),
        "a stored value that is CSS": lambda: theme_css({**SAND, "light": {**SAND["light"], "bg": "#fff}*{color:red"}}),
        "a follower of nothing": lambda: check_theme({**SAND, "follow": {**SAND["follow"], "link": {"from": "x", "own": []}}}),
        "a mark on no colour": lambda: check_theme({**SAND, "set": ["light:button"]})}.items():
    check(f"negative: {what}: refused", refused(fn))
check("negative: a refused change leaves the theme as it was", SAND == before)

print(f"\n{'all passed' if not FAILED else f'{FAILED} failed'}")
sys.exit(1 if FAILED else 0)
