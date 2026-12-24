import getpass

from fabriclib.common.errors import ValidationError
from fabriclib.samba.change_signin_suffix import change_signin_suffix
from fabriclib.system.apply_changes import apply_changes

USAGE = """usage: fabricctl domain signin-suffix show                       the suffix of people's long names, and the others
       fabricctl domain signin-suffix set <suffix> [--no-apply]    people sign in as <name>@<suffix> too
       fabricctl domain signin-suffix add <suffix> [--no-apply]    another suffix the domain also accepts
       fabricctl domain signin-suffix remove <suffix> [--no-apply] a suffix stops being accepted
       fabricctl domain signin-suffix clear [--no-apply]           no suffix: people are <name>@<AD domain> again
  The sign-in suffix (manual 1.6.3.21): people keep their short name; the long name is one more they sign in by.
  A change is applied at once unless --no-apply: the domain's list is written, people's long names follow, and a
  removed suffix stops being accepted. A long name set by hand is left as it is. On the root site only."""


def run_signin_suffix_command(v, args):
    """Purpose: `fabricctl domain signin-suffix …` (manual 4.6): only parses and routes to change_signin_suffix,
             as root.
    Inputs:  v — rendered vars (ad_domain, ad_signin_suffix, ad_signin_suffixes_extra); args — list of str after
             `signin-suffix`.
    Returns: exit status: 0 done, 1 refused (with why) or a failed apply, 2 usage.
    Fails:   OSError from the vars file or the audit log (propagates).
    Feeds:   samba/run_domain_command."""
    if args == ["show"]:
        suffix, extras = v.get("ad_signin_suffix") or "", v.get("ad_signin_suffixes_extra") or []
        print(f"sign-in suffix: {suffix or 'none'}" + (f" (people sign in as <name>@{suffix} too)" if suffix else
                                                      f" (people are <name>@{v.get('ad_domain')})"))
        print(f"also accepted: {', '.join(extras) or 'none'}")
        return 0
    rest = [a for a in args if a != "--no-apply"]
    if not rest or rest[0] not in ("set", "add", "remove", "clear") or len(rest) != (1 if rest[0] == "clear" else 2) \
            or len(args) - len(rest) > 1 or any(a.startswith("-") for a in rest[1:]):
        print(USAGE)
        return 2
    try:
        done = change_signin_suffix(getpass.getuser(), rest[0], rest[1] if len(rest) == 2 else "", source="cli")
    except ValidationError as e:
        print(f"refused: {e}")
        return 1
    if not done["changed"]:
        print("nothing to change: the settings already say so")
        return 0
    print(f"sign-in suffix: {done['suffix'] or 'none'}; also accepted: {', '.join(done['extras']) or 'none'}")
    if "--no-apply" in args:
        print("recorded; apply with: sudo fabricctl --apply")
        return 0
    ok, output = apply_changes("root", "cli")
    print("applied (the domain's list and people's long names follow)" if ok else output[-2000:])
    return 0 if ok else 1
