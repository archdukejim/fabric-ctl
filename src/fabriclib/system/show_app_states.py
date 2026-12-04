from fabriclib.proxy.app_states import app_states


def show_app_states(vars_, base, states=app_states):
    """Purpose: print each proxied app and its state, for `fabricctl status` (manual 1.8.10.13): up, down (its upstream
             does not answer), failed (left out by the fallback, with why), disabled or not applied yet.
    Inputs:  vars_ — the host's vars; base — the deploy base; states — app_states (tests).
    Returns: None; a heading and one line per app, or one line saying there is none.
    Fails:   never (an app's state that cannot be read is said so on its line by app_states).
    Feeds:   cli (`fabricctl status`)."""
    rows = states(vars_, base, live=True)
    print("\nproxied apps:")
    if not rows:
        print("  none")
    for r in rows:
        print(f"  {r['fqdn']:<32} {r['state']:<12} {r['upstream']}" + (f"  ({r['why']})" if r.get("why") else ""))
