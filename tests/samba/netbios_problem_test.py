"""The Domain short name (manual 1.6.3.20): what it may be, what setup suggests, and its question asked, refused
and asked again. Pure logic.
    python3 tests/samba/netbios_problem_test.py"""
import builtins
import contextlib
import io
import os
import sys
import types

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "src"))
from fabriclib.menu.constants import IMMUTABLE_KEYS  # noqa: E402
from fabriclib.samba.netbios_problem import netbios_problem  # noqa: E402
from fabriclib.samba.suggested_netbios import suggested_netbios  # noqa: E402
from fabriclib.settings.constants import CONSOLE_ONLY  # noqa: E402
from fabriclib.setup.ask_netbios import ask_netbios  # noqa: E402

PASS = FAIL = 0


def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"PASS {name}")
    else:
        FAIL += 1
        print(f"FAIL {name} {str(detail)[:400]}")


def asked(v, answers):
    """The question asked with these vars and answers: (the prompts shown, what it printed, vars after)."""
    ctx = types.SimpleNamespace(vars=dict(v))
    feed, real, prompts, out = iter(answers), builtins.input, [], io.StringIO()
    builtins.input = lambda prompt="": (prompts.append(prompt), next(feed))[1]
    try:
        with contextlib.redirect_stdout(out):
            ask_netbios(ctx)
    except StopIteration:
        pass
    finally:
        builtins.input = real
    return prompts, out.getvalue(), ctx.vars


# ---- the rule
check("accepted: letters, digits and hyphens up to 15, in either case",
      [netbios_problem(n) for n in ("LAN", "lan", "J-J", "A", "a1", "ABCDEFGHIJKLMNO", "9lives")] == [""] * 7)
check("refused: none, 16 characters, a dot, an underscore, a space, a leading hyphen",
      all("1 to 15 letters, digits or hyphens" in netbios_problem(n)
          for n in ("", "ABCDEFGHIJKLMNOP", "j.j", "j_j", "j j", "-lan")),
      [netbios_problem(n) for n in ("", "ABCDEFGHIJKLMNOP", "j.j", "j_j", "j j", "-lan")])
check("refused: digits only, saying so", "not only digits" in netbios_problem("12345"))
check("refused: this host's own name, in any case, naming it; the host's full name and a long one are cut as its "
      "account's is",
      "this host's own name (pi-core)" in netbios_problem("PI-CORE", hostname="pi-core.lan.test")
      and "this host's own name" in netbios_problem("a-very-long-hos", hostname="a-very-long-host-name")
      and netbios_problem("LAN", hostname="pi-core") == "")
check("refused: the domain controller's name, naming it",
      "the domain controller's name (dc-0001)" in netbios_problem("DC-0001", dc_name="dc-0001")
      and netbios_problem("LAN", dc_name="dc-0001") == "")
check("refused: the short name of a fabric this one is made beside (a trust needs two names)",
      "made beside" in netbios_problem("home", others=["HOME"]) and netbios_problem("LAN", others=["HOME"]) == "")
check("every refusal says Domain short name, never NetBIOS",
      all("Domain short name" in p and "NetBIOS" not in p for p in (
          netbios_problem(""), netbios_problem("1"), netbios_problem("pi", hostname="pi"),
          netbios_problem("dc", dc_name="dc"), netbios_problem("x", others=["x"]))))

# ---- the suggestion
check("suggested: the AD domain's first label in upper case, cut to 15",
      suggested_netbios("ad.lan.test") == "AD" and suggested_netbios("Corp.example.net") == "CORP"
      and suggested_netbios("a-very-long-first-label.test") == "A-VERY-LONG-FIR")
check("no suggestion: no AD domain; a first label that is the host's own name, the DC's, or only digits",
      [suggested_netbios(""), suggested_netbios("lan.example.org", hostname="lan"),
       suggested_netbios("dc-0001.example.org", dc_name="dc-0001"), suggested_netbios("2024.example.org")]
      == ["", "", "", ""])

# ---- the question
V = {"ad_domain": "ad.lan.test", "hostname": "pi-core", "dc_name": "dc-0001"}
prompts, out, after = asked(V, [""])
# covers: ask:setup.ad_netbios setting:ad_netbios +
check("Enter takes the suggestion; the question says Domain short name, carries the permanent mark and its default",
      after.get("ad_netbios") == "AD" and len(prompts) == 1 and "Domain short name" in prompts[0]
      and "⚠ Permanent" in prompts[0] and "[AD]" in prompts[0] and "NetBIOS" not in prompts[0], (prompts, after))
prompts, out, after = asked(V, ["home"])
check("an answer is kept in upper case", after.get("ad_netbios") == "HOME", after)
prompts, out, after = asked({**V, "ad_netbios": "FAMILY"}, [""])
check("a value already set is the default", "[FAMILY]" in prompts[0] and after["ad_netbios"] == "FAMILY", prompts)
# covers: ask:setup.ad_netbios setting:ad_netbios -
prompts, out, after = asked(V, ["this-name-is-too-long", "12345", "pi-core", "dc-0001", "j_j", "FAMILY"])
check("negative: too long, digits only, the host's name, the DC's name, an underscore: each refused with its reason "
      "and asked again, nothing set until a good answer",
      len(prompts) == 6 and after.get("ad_netbios") == "FAMILY" and out.count("1 to 15 letters") == 2
      and "not only digits" in out and "this host's own name" in out and "the domain controller's name" in out,
      (len(prompts), out[-500:]))
prompts, out, after = asked(V, ["12345"])
check("negative: a refused answer alone leaves the setting unset", "ad_netbios" not in after, after)
prompts, out, after = asked({"ad_domain": "lan.example.org", "hostname": "lan"}, ["", "HOME"])
check("the default that collides is not offered: the question has no default, says why, and Enter alone is refused",
      "[" not in prompts[0].split("Permanent")[-1] and "no default" in out and "this host's own name (lan)" in out
      and "is needed" in out and after.get("ad_netbios") == "HOME", (prompts, out))

# ---- permanent
check("ad_netbios is permanent: the vars editor refuses it and a settings file cannot carry it",
      "ad_netbios" in IMMUTABLE_KEYS and "ad_netbios" in [k for k, _, _ in CONSOLE_ONLY])

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
