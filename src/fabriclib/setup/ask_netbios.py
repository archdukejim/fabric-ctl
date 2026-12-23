from fabriclib.common.ask import ask
from fabriclib.common.console import NC, YELLOW
from fabriclib.samba.netbios_problem import netbios_problem
from fabriclib.samba.suggested_netbios import suggested_netbios
from fabriclib.setup.permanent_mark import permanent_mark


def ask_netbios(ctx):
    """Purpose: the Domain short name's question (manual 1.6.3.20), asked by setup after the AD domain when it is not
             set: the `LAN` of `LAN\\jim`, chosen once. It names itself "Domain short name" to people; `ad_netbios`
             is the setting.
    Inputs:  ctx — SetupContext; reads ctx.vars ad_domain, hostname, dc_name; sets ctx.vars["ad_netbios"].
             Interactive.
    Returns: None; ctx.vars["ad_netbios"] set, in upper case (the question marked "⚠ Permanent"; Enter takes the
             value already set or the suggestion, the AD domain's first label; when that label is a name the domain
             cannot have, there is no default and the question says why; a refused answer is asked again with its
             reason).
    Fails:   EOFError from input().
    Feeds:   setup/collect_vars, setup/advanced/menu_items."""
    v = ctx.vars
    host, dc = str(v.get("hostname") or ""), str(v.get("dc_name") or "")
    current = str(v.get("ad_netbios") or "").upper()
    if current and netbios_problem(current, host, dc):
        current = ""
    suggestion = current or suggested_netbios(v.get("ad_domain"), host, dc)
    if not suggestion and v.get("ad_domain"):
        first = str(v["ad_domain"]).split(".")[0].upper()
        print(f"    {YELLOW}no default: {netbios_problem(first, host, dc) or 'the AD domain gives none'}{NC}")
    while True:
        answer = ask("setup.ad_netbios", f"    Domain short name (the LAN of LAN\\jim){permanent_mark('ad_netbios')}"
                                         f"{f' [{suggestion}]' if suggestion else ''}: ").strip()
        chosen = (answer or suggestion).upper()
        problem = netbios_problem(chosen, host, dc) if chosen else "a Domain short name is needed"
        if not problem:
            v["ad_netbios"] = chosen
            return
        print(f"    {YELLOW}{problem}{NC}")
