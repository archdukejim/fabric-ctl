from fabriclib.common.ask import ask
from fabriclib.common.console import NC, YELLOW
from fabriclib.samba.signin_suffix_problem import signin_suffix_problem
from fabriclib.samba.suggested_signin_suffix import suggested_signin_suffix


def ask_signin_suffix(ctx):
    """Purpose: the sign-in suffix's question (manual 1.6.3.21), asked by setup after the AD domain and the Domain
             short name: the `example.org` of the long name `jim@example.org`. It is not permanent (changed later
             with `fabricctl domain signin-suffix`), and "none" is an answer: people then sign in by their short
             name, as before 0.11.0.
    Inputs:  ctx — SetupContext; reads ctx.vars domain, ad_domain, ad_signin_suffix, ad_signin_suffixes_extra; sets
             ctx.vars["ad_signin_suffix"]. Interactive.
    Returns: None; ctx.vars["ad_signin_suffix"] set, in lower case, "" for none (Enter takes the value already set
             or the suggestion, the organisation's own name; with neither, Enter is none; a refused answer is asked
             again with its reason).
    Fails:   EOFError from input().
    Feeds:   setup/collect_vars, setup/advanced/menu_items."""
    v = ctx.vars
    ad, extras = str(v.get("ad_domain") or ""), list(v.get("ad_signin_suffixes_extra") or [])
    current = str(v.get("ad_signin_suffix") or "").lower()
    if current and signin_suffix_problem(current, ad, extras):
        current = ""
    suggestion = current or suggested_signin_suffix(v.get("domain"), ad)
    while True:
        answer = ask("setup.ad_signin_suffix",
                     "    Sign-in suffix (the example.org of jim@example.org; \"none\" for short names only) "
                     f"[{suggestion or 'none'}]: ").strip().lower()
        chosen = "" if answer == "none" else (answer or suggestion)
        problem = signin_suffix_problem(chosen, ad, extras) if chosen else ""
        if not problem:
            v["ad_signin_suffix"] = chosen
            return
        print(f"    {YELLOW}{problem}{NC}")
