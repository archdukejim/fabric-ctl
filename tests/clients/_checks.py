"""What the tests of this folder share: the repository on the path and a check that counts failures."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))
FAILED = [0]


def check(name, cond, detail=""):
    FAILED[0] += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {str(detail)[:400]}"))


def refused(fn, *args):
    """The message a ValidationError carries, or "" when the call was accepted."""
    from fabriclib.common.errors import ValidationError
    try:
        fn(*args)
        return ""
    except ValidationError as exc:
        return str(exc)


def done():
    print(f"\n{'FAILED' if FAILED[0] else 'all passed'} ({FAILED[0]} failures)")
    sys.exit(1 if FAILED[0] else 0)
