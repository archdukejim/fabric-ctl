from fabriclib.common.errors import ValidationError
from fabriclib.samba.signin_suffix_problem import signin_suffix_problem

ACTIONS = ("set", "add", "remove", "clear")


def next_signin_suffixes(action, suffix, ad_domain, now, extras):
    """Purpose: the sign-in suffixes after one change (manual 1.6.3.21), or why it is refused: the rule the
             command, the console and the menu share. `set` over a suffix that exists replaces it (the old one is
             removed, not kept as an extra); `set` to one of the extras promotes it.
    Inputs:  action — one of ACTIONS; suffix — the name (set, add, remove; case is ignored); ad_domain — the AD
             domain; now — the suffix people get, in lower case, or ""; extras — the others, in lower case.
    Returns: (the suffix people get, or "", [the others]).
    Fails:   ValidationError: an unknown action; a suffix the domain cannot take (signin_suffix_problem: not a DNS
             name, the AD domain itself, listed already); removing a name that is not listed.
    Feeds:   samba/change_signin_suffix; the console's dev preview (webui/devpreview/fake_directory)."""
    if action not in ACTIONS:
        raise ValidationError(f"sign-in suffix: {action!r} is not one of {', '.join(ACTIONS)}")
    low = str(suffix or "").strip().lower()
    extras = list(extras)
    if action == "set":
        others = [x for x in extras if x != low]
        problem = signin_suffix_problem(low, ad_domain, others)
        if problem:
            raise ValidationError(problem)
        return low, others
    if action == "add":
        problem = signin_suffix_problem(low, ad_domain, [now, *extras] if now else extras)
        if problem:
            raise ValidationError(problem)
        return now, extras + [low]
    if action == "remove":
        if low and low == now:
            return "", extras
        if low in extras:
            return now, [x for x in extras if x != low]
        listed = ", ".join([now, *extras] if now else extras) or "none"
        raise ValidationError(f"the sign-in suffix {low or suffix!r} is not listed (listed: {listed})")
    return "", []
