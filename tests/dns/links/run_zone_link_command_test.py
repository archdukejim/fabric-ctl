#!/usr/bin/env python3
"""`fabricctl zone-link` applies what it changed (manual 1.4.1.14): at once, not with --no-apply, and a failed apply is
an error that says the change is saved. Pure: the link's units and the apply stood in for (the zones suite runs the
real command).

    python3 tests/dns/links/run_zone_link_command_test.py
"""
import contextlib
import io
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, os.path.join(REPO, "src"))
import fabriclib.dns.links.run_zone_link_command as cmd  # noqa: E402

FAILED = 0
CALLS = []
APPLY = (True, "")


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {detail}"))


def run(*argv):
    CALLS.clear()
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cmd.run_zone_link_command(list(argv))
    return code, out.getvalue(), err.getvalue()


def add(actor, zone, addresses, port, hide_public=False):
    CALLS.append(("add", zone, addresses, port, hide_public))
    return {"zone": zone, "addresses": addresses, "port": 53, "warnings": ["lab.home.lan: no answer from 192.168.1.9"]}


cmd.add_link = add
cmd.remove_link = lambda actor, zone: CALLS.append(("remove", zone)) or {"zone": zone}
cmd.apply_changes = lambda actor, source: CALLS.append(("apply", actor, source)) or APPLY

code, out, err = run("add", "lab.home.lan", "192.168.1.9", "192.168.1.10")
check("add: linked, then applied; a silent server is a warning on stderr, not a failure", code == 0 and CALLS ==
      [("add", "lab.home.lan", ["192.168.1.9", "192.168.1.10"], "53", False), ("apply", "root", "cli")]
      and out.endswith("applied\n") and err == "warning: lab.home.lan: no answer from 192.168.1.9\n", (CALLS, out, err))
code, out, err = run("remove", "lab.home.lan")
check("remove: removed, then applied", code == 0 and CALLS == [("remove", "lab.home.lan"), ("apply", "root", "cli")], CALLS)
code, out, err = run("remove", "lab.home.lan", "--no-apply")
check("--no-apply: recorded only, saying how to apply", code == 0 and CALLS == [("remove", "lab.home.lan")]
      and "sudo fabricctl --apply" in out, (CALLS, out))
APPLY = (False, "bind9: something broke")
code, out, err = run("remove", "lab.home.lan")
check("negative: the apply fails: exit 1, its output and that the change is saved", code == 1 and "something broke" in err
      and "saved but not published" in err and "applied" not in out, (out, err))

print(f"\n{'all passed' if not FAILED else f'{FAILED} failed'}")
sys.exit(1 if FAILED else 0)
