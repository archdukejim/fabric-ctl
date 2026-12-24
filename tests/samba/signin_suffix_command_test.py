"""`fabricctl domain signin-suffix` and its unit (manual 1.6.3.21), without a DC: each action's change to the
settings, each refusal with the settings unchanged, the audit, and the command's routing. What an apply then does to
the domain is dc.py's.
    python3 tests/samba/signin_suffix_command_test.py"""
import contextlib
import io
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "src"))
import fabriclib.samba.change_signin_suffix as m_change  # noqa: E402
import fabriclib.samba.run_signin_suffix_command as m_cmd  # noqa: E402
from fabriclib.common.errors import ValidationError  # noqa: E402
from fabriclib.samba.run_domain_command import run_domain_command  # noqa: E402

PASS = FAIL = 0
V = {"ad_domain": "ad.j-j.test", "domain": "lan.j-j.test"}
SAVED, AUDIT, APPLIED, ROOT, DENY = [], [], [], [True], [None]


def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"PASS {name}")
    else:
        FAIL += 1
        print(f"FAIL {name} {str(detail)[:400]}")


def _access(v, caller, permission, *a):
    if DENY[0]:
        raise ValidationError(DENY[0])


m_change.load_vars = lambda path=None: V
m_change.save_vars = lambda data, path=None: SAVED.append((data.get("ad_signin_suffix"),
                                                           list(data.get("ad_signin_suffixes_extra") or [])))
m_change.vars_lock = contextlib.nullcontext
m_change.write_audit = lambda actor, event, detail, source: AUDIT.append((actor, event, detail, source))
m_change.check_access = _access
m_change.is_root_site = lambda: ROOT[0]
m_cmd.apply_changes = lambda actor, source: (APPLIED.append(source), (True, ""))[1]


def cli(*args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = run_domain_command(V, ["signin-suffix", *args])
    return code, out.getvalue()


def state():
    return V.get("ad_signin_suffix") or "", list(V.get("ad_signin_suffixes_extra") or [])


# covers: cli:domain.signin-suffix +
code, out = cli("show")
check("show, with none set: none, and people are <name>@<AD domain>",
      code == 0 and "sign-in suffix: none" in out and "<name>@ad.j-j.test" in out and "also accepted: none" in out, out)
code, out = cli("set", "J-J.Test")
check("set: the suffix saved in lower case, audited AD_SIGNIN_SUFFIX, applied at once",
      code == 0 and state() == ("j-j.test", []) and AUDIT[-1][1] == "AD_SIGNIN_SUFFIX" and "set j-j.test" in AUDIT[-1][2]
      and AUDIT[-1][3] == "cli" and APPLIED == ["cli"] and "applied" in out, (code, out, state(), AUDIT))
code, out = cli("add", "second.test", "--no-apply")
check("add --no-apply: an extra saved, not applied, saying how to apply",
      code == 0 and state() == ("j-j.test", ["second.test"]) and APPLIED == ["cli"] and "fabricctl --apply" in out, out)
audits = len(AUDIT)
code, out = cli("set", "j-j.test")
check("set to what is set already: nothing saved, nothing audited, nothing applied",
      code == 0 and "nothing to change" in out and len(AUDIT) == audits and APPLIED == ["cli"], out)
code, out = cli("set", "second.test", "--no-apply")
check("set to one of the extras: it becomes the suffix and leaves the extras; the old suffix is removed, not kept",
      code == 0 and state() == ("second.test", []), state())
cli("add", "third.test", "--no-apply")
code, out = cli("show")
check("show: the suffix and the others", "sign-in suffix: second.test" in out and "also accepted: third.test" in out, out)
code, out = cli("remove", "third.test", "--no-apply")
check("remove an extra", code == 0 and state() == ("second.test", []), state())
cli("add", "third.test", "--no-apply")
code, out = cli("remove", "second.test", "--no-apply")
check("remove the suffix itself: none people get; the extras stay", code == 0 and state() == ("", ["third.test"]), state())
cli("set", "j-j.test", "--no-apply")
code, out = cli("clear")
check("clear: no suffix and no extras, applied (the apply takes them off the domain's list)",
      code == 0 and state() == ("", []) and APPLIED == ["cli", "cli"] and "clear" in AUDIT[-1][2], (state(), AUDIT[-1]))

# ---- refused, the settings unchanged
cli("set", "j-j.test", "--no-apply")
cli("add", "second.test", "--no-apply")
before, audits, saves = state(), len(AUDIT), len(SAVED)
for args, words in ((("set", "family"), "a DNS name of two labels or more"),
                    (("set", "ad.j-j.test"), "is the AD domain itself"),
                    (("add", "J-J.test"), "listed already"),
                    (("add", "second.test"), "listed already"),
                    (("add", "bad name.test"), "a DNS name of two labels or more"),
                    (("remove", "never.test"), "is not listed (listed: j-j.test, second.test)")):
    code, out = cli(*args, "--no-apply")
    # covers: cli:domain.signin-suffix -
    check(f"refused: {' '.join(args)} ({words}); nothing saved, nothing audited",
          code == 1 and out.startswith("refused: ") and words in out and state() == before and len(AUDIT) == audits
          and len(SAVED) == saves, (code, out, state()))
ROOT[0] = False
code, out = cli("set", "other.test", "--no-apply")
check("refused on a site that is not the root: the suffixes are the domain's", code == 1 and "root site" in out
      and state() == before, out)
ROOT[0] = True
DENY[0] = "only a Directory Administrator may do this"
code, out = cli("clear")
check("refused without the permission (domain:admin), before anything is read", code == 1
      and "only a Directory Administrator" in out and state() == before, out)
DENY[0] = None
for args in ((), ("set",), ("set", "a.test", "b.test"), ("clear", "x.test"), ("rename", "a.test"), ("set", "--force"),
             ("add", "a.test", "--no-apply", "--no-apply")):
    code, out = cli(*args)
    check(f"usage (exit 2), nothing changed: signin-suffix {' '.join(args)}", code == 2 and "usage:" in out
          and state() == before, (code, out[:80]))
try:
    m_change.change_signin_suffix("root", "rename", "a.test")
    said = "accepted"
except ValidationError as e:
    said = str(e)
check("the unit refuses an action it does not have", "is not one of set, add, remove, clear" in said, said)
print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
