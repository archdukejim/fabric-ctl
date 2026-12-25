#!/usr/bin/env python3
"""The menu's Sign-in Suffix screen (manual 1.6.3.21): each choice reaches the command's own unit, a refusal is
shown and changes nothing, and the menu's working copy follows what was saved. The terminal and the unit are stood
in for; the unit itself is tests/samba/signin_suffix_command_test.py's.

    python3 tests/menu/edit_signin_suffix_test.py
"""
import contextlib
import io
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "src"))
import fabriclib.menu.edit_signin_suffix as m  # noqa: E402
from fabriclib.common.errors import ValidationError  # noqa: E402

FAILED = 0


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {str(detail)[:400]}"))


def screen(answers, data, refuse=""):
    """The screen with these answers typed; returns (what the unit was asked, what was printed)."""
    left, calls = list(answers), []

    def change(actor, action, suffix="", source="cli"):
        calls.append((action, suffix, source))
        if refuse:
            raise ValidationError(refuse)
        return {"suffix": suffix.lower() if action == "set" else ("" if action == "clear" else "now.test"),
                "extras": [suffix.lower()] if action == "add" else [], "changed": True}

    real = m.ask, m.change_signin_suffix, m.os.system
    m.ask = lambda key, prompt, default="": left.pop(0)
    m.change_signin_suffix, m.os.system = change, lambda cmd: 0
    out = io.StringIO()
    try:
        with contextlib.redirect_stdout(out):
            m.edit_signin_suffix(data)
    finally:
        m.ask, m.change_signin_suffix, m.os.system = real
    return calls, out.getvalue()


data = {"ad_domain": "ad.lan.test"}
# covers: ask:menu.signin.option ask:menu.signin.suffix +
calls, out = screen(["s", "People.Test", "b"], data)
check("positive: s sets people's suffix through the command's unit, as the menu; the working copy follows",
      calls == [("set", "People.Test", "menu")] and data["ad_signin_suffix"] == "people.test"
      and "Saved: it goes live at the menu's apply." in out and "jim@people.test" in out, (calls, data, out[-300:]))
calls, out = screen(["a", "old.test", "b"], data)
check("positive: a adds a suffix the domain also accepts", calls == [("add", "old.test", "menu")]
      and data["ad_signin_suffixes_extra"] == ["old.test"], (calls, data))
calls, out = screen(["r", "old.test", "b"], data)
check("positive: r removes one", calls == [("remove", "old.test", "menu")], calls)
calls, out = screen(["c", "b"], data)
check("positive: c clears them all, asking no name", calls == [("clear", "", "menu")]
      and data["ad_signin_suffix"] == "" and data["ad_signin_suffixes_extra"] == [], (calls, data))
before = {"ad_domain": "ad.lan.test", "ad_signin_suffix": "people.test", "ad_signin_suffixes_extra": []}
data = dict(before)
# covers: ask:menu.signin.suffix -
calls, out = screen(["s", "nodots", "b"], data, refuse="the sign-in suffix 'nodots': a DNS name of two labels or more")
check("negative: a refusal is shown with its reason, and the working copy is unchanged",
      "Refused, nothing changed: the sign-in suffix 'nodots'" in out and data == before, (out[-300:], data))
# covers: ask:menu.signin.option -
calls, out = screen(["x", "", "b"], data)
check("negative: another key does nothing: the unit is not reached", calls == [] and data == before, calls)

print(f"\n{'all passed' if not FAILED else f'{FAILED} failed'}")
sys.exit(1 if FAILED else 0)
