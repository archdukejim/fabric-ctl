#!/usr/bin/env python3
"""Setup's own carry-over (setup/ask_carry_over; manual 1.3.7.16.4 as built): a terminal's offer after the mode, the
bundle and its key, the plan shown before anything changes, a refusal said and asked again, the one yes, then the
parts that run before setup and their settings file as setup's answers. The carry-over itself is stood in for (its
parts on real files are tests/carryover/carry_over_test.py's, on real containers tests/sandbox/rebuild.sh's); the
rest after setup is tests/setup/detach/run_carry_over_test.py's.

    python3 tests/setup/ask_carry_over_test.py
"""
import contextlib
import io
import os
import sys
import tempfile
import types

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))
import fabriclib.setup.site.pick_bundle as pb  # noqa: E402
from fabriclib.common.ask import use_front_end  # noqa: E402
from fabriclib.common.errors import ValidationError  # noqa: E402
from fabriclib.setup.ask_carry_over import ask_carry_over, wants_carry_over  # noqa: E402
from fabriclib.setup.errors import SetupError  # noqa: E402
from fabriclib.setup.site.question_view import question_view  # noqa: E402

FAILED = 0


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {detail}"))


class Front:
    """Answers by question ID, in order; records what was asked."""

    def __init__(self, answers):
        self.answers, self.asked = {k: list(v) for k, v in answers.items()}, []

    def ask(self, qid, prompt, secret):
        self.asked.append(qid)
        return self.answers[qid].pop(0) if self.answers.get(qid) else ""


tmp = tempfile.mkdtemp()
folder = os.path.join(tmp, "backups")
os.makedirs(folder)
NAME = "fabric-fabric-1-20261231T030000Z-manual.fabric.tar"
BUNDLE = os.path.join(folder, NAME)
open(BUNDLE, "wb").close()
LISTED = [{"file": NAME, "path": BUNDLE, "kind": "manual", "fabric_version": "0.12.0", "size": 3 << 20,
           "error": None}]
SETTINGS = os.path.join(tmp, "work", "vars.yaml")
pb.check_bundle = lambda path: {"host": "fabric-1"}


def ctx_for(base, **over):
    config = os.path.join(base, "fabric", "config")
    return types.SimpleNamespace(**{"deploy_base": base, "config_dir": config,
                                    "vars_file": os.path.join(config, "vars.yaml"), "user_vars_file": None,
                                    "join_invitation": None, "carry_key": None, "carried_domain": None,
                                    "non_interactive": False,
                                    "assume_yes": False, **over})


def run(answers, refuse=None, ctx=None):
    """ask_carry_over with these answers; refuse: the messages the plan refuses with, in turn."""
    front, calls, refusals = Front(answers), [], list(refuse or [])

    def fake_carry(base, config_dir, path, key, version, actor, running=True, work_dir=None):
        calls.append({"path": path, "key": key, "version": version, "actor": actor, "running": running})
        if not running and refusals:
            raise ValidationError(refusals.pop(0))
        return {"state": "done" if running else "planned", "parts": ["settings", "pki"] if running else [],
                "settings_file": SETTINGS if running else None, "left": {}, "domain": "lab.test"}

    ctx = ctx or ctx_for(os.path.join(tmp, "new"))
    use_front_end(front)
    said = io.StringIO()
    try:
        with contextlib.redirect_stdout(said):
            out = ask_carry_over(ctx, "0.12.0", folder=folder, bundles=lambda f: LISTED, carry=fake_carry,
                                 work_dir=os.path.join(tmp, "work"))
        return out, None, ctx, front, calls, said.getvalue()
    except SetupError as exc:
        return None, str(exc), ctx, front, calls, said.getvalue()
    finally:
        use_front_end(None)


print("--- a terminal's offer")
# covers: ask:setup.carry_over +
for answer, want in (("y", True), ("Yes", True), ("", False), ("n", False)):
    front = Front({"setup.carry_over": [answer]})
    use_front_end(front)
    got = wants_carry_over(ctx_for(os.path.join(tmp, "new")))
    use_front_end(None)
    check(f"{answer!r} -> {want}", got is want and front.asked == ["setup.carry_over"], (got, front.asked))
# covers: ask:setup.carry_over -
front = Front({"setup.carry_over": ["maybe"]})
use_front_end(front)
got = wants_carry_over(ctx_for(os.path.join(tmp, "new")))
check("negative: an answer that is not yes is no: nothing is carried on a guess", got is False, got)
for why, over in (("an unattended run", {"non_interactive": True}), ("--yes", {"assume_yes": True}),
                  ("--file", {"user_vars_file": "/root/site.yaml"}), ("--join", {"join_invitation": "fabric-join-1.x"})):
    front = Front({"setup.carry_over": ["y"]})
    use_front_end(front)
    got = wants_carry_over(ctx_for(os.path.join(tmp, "new"), **over))
    check(f"negative: {why}: not asked, not carried (the parts are named with the command)",
          got is False and front.asked == [], (got, front.asked))
use_front_end(None)
view = question_view("carry_over.start", "Carry these over: the settings and the CA now, the rest when setup has "
                     "finished? [y/N]: ", False)
check("the site shows the one yes as buttons, No first (the default changes nothing)",
      [c[0] for c in view["choices"]] == ["n", "y"], view)

print("--- the questions")
GOOD = {"carry_over.bundle": ["1"], "carry_over.key": ["a passphrase for this test"], "carry_over.start": ["y"]}
# covers: ask:carry_over.bundle ask:carry_over.key ask:carry_over.start +
out, err, ctx, front, calls, said = run(GOOD)
check("the bundle by its number, its key, one yes: the run's record gets the bundle's path only",
      out == {"bundle": BUNDLE} and err is None, (out, err))
check("the plan is shown before anything changes: the first call only plans, the second runs",
      [c["running"] for c in calls] == [False, True] and all(c["path"] == BUNDLE and c["actor"] == "setup"
                                                               and c["version"] == "0.12.0" for c in calls), calls)
check("the key is held in memory for the parts after setup, and the carried settings are setup's answers",
      ctx.carry_key == {"passphrase": "a passphrase for this test", "private_key": None}
      and ctx.user_vars_file == SETTINGS, (ctx.carry_key, ctx.user_vars_file))
check("the old install's domain is kept as the default setup offers for the domain (Enter keeps it)",
      ctx.carried_domain == "lab.test", ctx.carried_domain)
check("the questions, in order", front.asked == ["carry_over.bundle", "carry_over.key", "carry_over.start"],
      front.asked)
out, err, ctx, front, calls, said = run(dict(GOOD, **{"carry_over.bundle": [BUNDLE],
                                                       "carry_over.key": ["AGE-SECRET-KEY-1EXAMPLE"]}))
check("the bundle by its path, a scheduled bundle's private key line",
      out == {"bundle": BUNDLE} and ctx.carry_key == {"passphrase": None, "private_key": "AGE-SECRET-KEY-1EXAMPLE"},
      (out, ctx.carry_key))

# covers: ask:carry_over.bundle ask:carry_over.key -
out, err, ctx, front, calls, said = run(
    {"carry_over.bundle": ["1", "1"], "carry_over.key": ["wrong", "a passphrase for this test"],
     "carry_over.start": ["y"]}, refuse=["the key does not open this bundle"])
check("negative: a wrong key: said, nothing changed, the bundle and the key asked again",
      out == {"bundle": BUNDLE} and "Refused, nothing changed: the key does not open this bundle" in said
      and front.asked == ["carry_over.bundle", "carry_over.key"] * 2 + ["carry_over.start"]
      and [c["running"] for c in calls] == [False, False, True], (front.asked, calls, said))
out, err, ctx, front, calls, said = run(
    dict(GOOD, **{"carry_over.bundle": ["7", "/nowhere/x.fabric.tar", "1"]}))
check("negative: a number not listed and a path that is no file: said, asked again",
      out == {"bundle": BUNDLE} and said.count("not a bundle listed, nor a file on this host") == 2, said)
state = {"refuse": 1}


def damaged_once(path):
    if state["refuse"]:
        state["refuse"] -= 1
        raise ValidationError("its manifest is damaged")
    return {"host": "fabric-1"}


pb.check_bundle = damaged_once
out, err, ctx, front, calls, said = run(dict(GOOD, **{"carry_over.bundle": ["1", "1"]}))
pb.check_bundle = lambda path: {"host": "fabric-1"}
check("negative: a bundle that is not whole: said as one that cannot be carried over, asked again",
      out == {"bundle": BUNDLE} and f"{NAME} cannot be carried over: its manifest is damaged" in said, said)

# covers: ask:carry_over.start -
for answer in ("", "n", "maybe"):
    out, err, ctx, front, calls, said = run(dict(GOOD, **{"carry_over.start": [answer]}))
    check(f"negative: {answer!r} at the plan: setup stops, nothing carried, no key kept",
          out is None and "nothing was carried or changed" in err and [c["running"] for c in calls] == [False]
          and ctx.carry_key is None and ctx.user_vars_file is None and ctx.carried_domain is None,
          (out, err, calls))

print("--- where it does not belong")
there = os.path.join(tmp, "there")
os.makedirs(os.path.join(there, "fabric", "config"))
open(os.path.join(there, "fabric", "config", "vars.yaml"), "w").close()
out, err, ctx, front, calls, said = run(GOOD, ctx=ctx_for(there))
check("negative: fabric is set up here: refused before any question, with the command that carries over into it",
      out is None and "fabricctl carry-over run" in err and front.asked == [] and calls == [], (err, front.asked))
for why, over in (("--file", {"user_vars_file": "/root/site.yaml"}), ("--join", {"join_invitation": "fabric-join-1.x"})):
    out, err, ctx, front, calls, said = run(GOOD, ctx=ctx_for(os.path.join(tmp, "new"), **over))
    check(f"negative: with {why}: refused before any question (a carry-over brings its own settings)",
          out is None and "without --file and --join" in err and front.asked == [] and calls == [], (err, front.asked))

print("--- the site's finish shows what was carried")
from fabriclib.setup.site.listener.page_for import _carried  # noqa: E402
html = _carried({"state": "done", "parts": ["dns", "people", "signin"], "left": {"dns": 2, "people": 0, "signin": 1}})
check("each part carried, how many entries it left, and where the list of them is",
      "<h2>Carried over from the old install</h2>" in html and "<li>dns: 2 left as they are</li>" in html
      and "<li>people</li>" in html and "fabricctl carry-over status" in html and "was not carried" not in html, html)
html = _carried({"state": "failed", "error": "the signin part does not run: <Keycloak> does not answer",
                 "finish": "sudo fabricctl carry-over run /var/backups/fabric/old.fabric.tar"})
check("negative: the rest refused: the reason, escaped, that fabric itself is set up, and the command that finishes it",
      "The rest was not carried over" in html and "&lt;Keycloak&gt;" in html and "<Keycloak>" not in html
      and "fabric itself is set up" in html
      and "<code>sudo fabricctl carry-over run /var/backups/fabric/old.fabric.tar</code>" in html, html)
check("negative: a resumed run without the key says the same command", "carry-over run" in _carried(
    {"state": "waiting", "error": "the key was held only for the first run", "finish": "sudo fabricctl carry-over run x"}))
check("a new install: nothing added to its finish", _carried(None) == "")

print(f"\n{'FAILED: ' + str(FAILED) if FAILED else 'all passed'}")
sys.exit(1 if FAILED else 0)
