"""The sign-in suffix (manual 1.6.3.21), pure: what a suffix may be, and the pass over people's rule (each long
name it sets, each it leaves, and that it changes nothing where no suffix was ever set).
    python3 tests/samba/signin_name_test.py"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[0:0] = [os.path.join(HERE, "..", "..", "src"), os.path.join(HERE, "..", "..", "src", "containers", "samba")]
from signin_name import signin_name  # noqa: E402
from fabriclib.samba.signin_suffix_problem import signin_suffix_problem  # noqa: E402
from fabriclib.samba.suggested_signin_suffix import suggested_signin_suffix  # noqa: E402

PASS = FAIL = 0
AD = "ad.j-j.test"


def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"PASS {name}")
    else:
        FAIL += 1
        print(f"FAIL {name} {str(detail)[:400]}")


# ---- the suggestion
check("suggested: fabric's domain without its first label; a domain of two labels suggests itself",
      [suggested_signin_suffix("home.j-j.test", AD), suggested_signin_suffix("J-J.test", AD),
       suggested_signin_suffix("a.b.c.test", AD)] == ["j-j.test", "j-j.test", "b.c.test"])
check("negative: no suggestion with no domain, or when the name is the AD domain itself",
      [suggested_signin_suffix("", AD), suggested_signin_suffix("x.ad.j-j.test", AD)] == ["", ""])
# ---- the suffix
check("accepted: a DNS name of two labels or more, in any case; the organisation's own name; a longer one",
      [signin_suffix_problem(s, AD) for s in ("j-j.test", "J-J.Test", "people.j-j.test", "a.b")] == [""] * 4)
bad = [signin_suffix_problem(s, AD) for s in ("", "family", "j_j.test", "-x.test", "x-.test", "a..b", "j j.test")]
check("refused: none, one label, an underscore, a hyphen at an end, an empty label, a space",
      all("a DNS name of two labels or more" in b for b in bad), bad)
long = "a" * 60 + ".test"
check("refused: over 64 characters, saying how many", "at most 64 characters (it has 65)" in
      signin_suffix_problem(long, AD) and signin_suffix_problem("a" * 59 + ".test", AD) == "")
check("refused: the AD domain itself, saying it is accepted already",
      "is the AD domain itself" in signin_suffix_problem("AD.J-J.test", AD))
check("refused: a suffix listed already, in any case",
      "listed already" in signin_suffix_problem("J-J.test", AD, listed=["j-j.test", "x.test"])
      and signin_suffix_problem("y.test", AD, listed=["j-j.test"]) == "")
check("refused: the AD domain or a suffix of a fabric this one has a trust with, naming that fabric",
      "belongs to home (ad.home.test)" in signin_suffix_problem("home.test", AD,
                                                                others={"home.test": "home (ad.home.test)"})
      and signin_suffix_problem("j-j.test", AD, others={"home.test": "home"}) == "")

# ---- the pass over people
S = "j-j.test"
check("a person on Samba's own form moves to the suffix",
      signin_name("jim", f"jim@{AD}", S, AD) == ("set", "jim@j-j.test"))
check("a person with no long name is given one", signin_name("jim", "", S, AD) == ("set", "jim@j-j.test")
      and signin_name("jim", None, S, AD) == ("set", "jim@j-j.test"))
check("a person on the suffix already is left as they are (the second run changes nothing)",
      signin_name("jim", "jim@j-j.test", S, AD) == ("same", "jim@j-j.test")
      and signin_name("jim", "Jim@J-J.TEST", S, AD) == ("same", "Jim@J-J.TEST"))
check("a person on an extra suffix moves to the suffix people get",
      signin_name("jim", "jim@old.test", S, AD, extras=["old.test"]) == ("set", "jim@j-j.test"))
check("the realm is compared without case", signin_name("jim", "jim@AD.J-J.TEST", S, AD) == ("set", "jim@j-j.test"))
check("negative: another name before the @ was set by hand: left alone, and said",
      signin_name("jim", f"james@{AD}", S, AD) == ("hand", f"james@{AD}")
      and signin_name("jim", "james@j-j.test", S, AD) == ("hand", "james@j-j.test"))
check("negative: a suffix fabric never had was set by hand: left alone, and said",
      signin_name("jim", "jim@elsewhere.test", S, AD) == ("hand", "jim@elsewhere.test"))
check("the suffix changed: people on the one being removed move to the new one",
      signin_name("jim", "jim@j-j.test", "new.test", AD, removed=["j-j.test"]) == ("set", "jim@new.test"))
check("the suffix cleared: people on it go back to Samba's own form; those already there stay",
      signin_name("jim", "jim@j-j.test", "", AD, removed=["j-j.test"]) == ("set", f"jim@{AD}")
      and signin_name("ann", f"ann@{AD}", "", AD, removed=["j-j.test"]) == ("same", f"ann@{AD}"))
check("…and a person on an extra that stays is not moved by the clearing",
      signin_name("jim", "jim@old.test", "", AD, extras=["old.test"], removed=["j-j.test"])
      == ("same", "jim@old.test"))
check("…nor is a hand-set name", signin_name("jim", "james@j-j.test", "", AD, removed=["j-j.test"])
      == ("hand", "james@j-j.test"))
never = [signin_name("jim", f"jim@{AD}", "", AD), signin_name("jim", "", "", AD), signin_name("jim", None, "", AD),
         signin_name("jim", "james@x.test", "", AD), signin_name("jim", "jim@old.test", "", AD, extras=["old.test"])]
check("negative: no suffix set and none being removed changes nobody: not Samba's form, not a missing name, not a "
      "hand-set one (an install that never sets a suffix is untouched)",
      all(action == "same" for action, _ in never), never)
check("the short name's own case is kept in the name written",
      signin_name("Jim.Smith", "", S, AD) == ("set", "Jim.Smith@j-j.test"))

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
