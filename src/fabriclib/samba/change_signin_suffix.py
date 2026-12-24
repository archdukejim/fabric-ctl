from fabriclib.access.check_access import check_access
from fabriclib.common.errors import ValidationError
from fabriclib.common.load_vars import load_vars
from fabriclib.common.save_vars import save_vars
from fabriclib.common.vars_lock import vars_lock
from fabriclib.common.write_audit import write_audit
from fabriclib.federation.common.is_root_site import is_root_site
from fabriclib.samba.signin_suffix_problem import signin_suffix_problem

ACTIONS = ("set", "add", "remove", "clear")


def change_signin_suffix(actor, action, suffix="", caller=None, source="cli", container="samba"):
    """Purpose: change the domain's sign-in suffixes in the settings (manual 1.6.3.21; `domain:admin`, the Directory
             Administrators): `set` the suffix people's long names take (`<name>@<suffix>`), `add` another the
             domain also accepts, `remove` one, or `clear` them all. Only the settings change here: the next apply
             lists the suffixes, moves people's long names, and takes off the domain's list each suffix fabric
             listed that is set no longer (2.1.6.125), so a removed suffix stops being accepted.
    Inputs:  actor — str, for the audit; action — one of ACTIONS; suffix — the name (set, add, remove; case is
             ignored); caller — the signed-in person's user name (fabric-agent's check: a Directory Administrator),
             or None (root); source — audit source; container — the DC's container (the check). Reads and writes
             vars.yaml under vars_lock.
    Returns: {"suffix": the suffix people get ("" for none), "extras": [the others], "changed": bool (False when
             the settings already were so: nothing saved, nothing audited)}.
    Fails:   ValidationError: from check_access; on a site that is not the root (the suffixes are the domain's,
             set where the domain is); an unknown action; a suffix the domain cannot take (signin_suffix_problem:
             not a DNS name, the AD domain itself, listed already); removing a name that is not listed. OSError,
             yaml.YAMLError.
    Feeds:   samba/run_signin_suffix_command (`fabricctl domain signin-suffix`).
    Notes:   audited AD_SIGNIN_SUFFIX. `set` over a suffix that exists replaces it (the old one is removed, not
             kept as an extra); `set` to one of the extras promotes it."""
    check_access(load_vars(), caller, "domain:admin", {}, container)
    if action not in ACTIONS:
        raise ValidationError(f"sign-in suffix: {action!r} is not one of {', '.join(ACTIONS)}")
    if not is_root_site():
        raise ValidationError("the sign-in suffixes are the domain's: change them on the root site, where they apply")
    low = str(suffix or "").strip().lower()
    with vars_lock():
        data = load_vars()
        ad = str(data.get("ad_domain") or "")
        now = str(data.get("ad_signin_suffix") or "").lower()
        extras = [str(x).lower() for x in data.get("ad_signin_suffixes_extra") or []]
        new, others = now, list(extras)
        if action == "set":
            others = [x for x in extras if x != low]
            problem = signin_suffix_problem(low, ad, others)
            if problem:
                raise ValidationError(problem)
            new = low
        elif action == "add":
            problem = signin_suffix_problem(low, ad, [now, *extras] if now else extras)
            if problem:
                raise ValidationError(problem)
            others = extras + [low]
        elif action == "remove":
            if low and low == now:
                new = ""
            elif low in extras:
                others = [x for x in extras if x != low]
            else:
                listed = ", ".join([now, *extras] if now else extras) or "none"
                raise ValidationError(f"the sign-in suffix {low or suffix!r} is not listed (listed: {listed})")
        else:
            new, others = "", []
        changed = (new, others) != (now, extras)
        if changed:
            data["ad_signin_suffix"], data["ad_signin_suffixes_extra"] = new, others
            save_vars(data)
    if changed:
        write_audit(actor, "AD_SIGNIN_SUFFIX", f"{action} {low}".strip() + f": suffix={new or 'none'} "
                    f"extras={','.join(others) or 'none'}", source)
    return {"suffix": new, "extras": others, "changed": changed}
