import os

from fabriclib.common.errors import ValidationError
from fabriclib.dns.common.own_names import OFF
from fabriclib.proxy.copy_apps_set import copy_apps_set
from fabriclib.proxy.load_apps_state import load_apps_state
from fabriclib.proxy.save_apps_state import save_apps_state
from fabriclib.proxy.test_nginx_config import test_nginx_config


def prestart_apps(v, base, test=test_nginx_config, state_file=None):
    """Purpose: before nginx starts (a reboot, a restart, an image update), choose the proxied apps' files it is given
             (manual 1.8.10.11, 1.8.10.17): apps.d, else the last good set apps.good, else none, each tested by nginx
             first; so nginx always starts with fabric's own names and the console, and the apps left out are marked
             failed, saying why.
    Inputs:  v — the settings (image_nginx, service_users.nginx, proxied_apps); base — the deploy base; test —
             test_nginx_config (tests); state_file — the record's path (tests; default APPS_STATE_FILE).
    Returns: "apps.d", "apps.good" or "none": the set apps.run now holds.
    Fails:   never: anything that goes wrong leaves apps.run empty (nginx starts with fabric's names alone), said in
             the record. A set that could not be tested (no image yet) is used as it is.
    Feeds:   proxy/run_apps_command (`fabricctl apps prestart`, the nginx unit's ExecStartPre)."""
    cfg = os.path.join(base, "nginx", "config")
    run = os.path.join(cfg, "apps.run")
    kw = {"path": state_file} if state_file else {}
    state = load_apps_state(**kw)
    whys, chosen = [], "none"
    try:
        for name in ("apps.d", "apps.good"):
            folder = os.path.join(cfg, name)
            if not os.path.isdir(folder):
                continue
            try:
                test(v, base, folder)
            except ValidationError as e:
                whys.append(f"{name}: {e}")
                continue
            chosen = name
            break
        have = copy_apps_set(os.path.join(cfg, chosen) if chosen != "none" else None, run)
    except Exception as e:                  # the start never fails for the apps' sake (1.8.10.11)
        whys.append(f"the apps' files could not be chosen: {e}")
        chosen, have = "none", []
        try:
            copy_apps_set(None, run)
        except OSError:
            pass
    want = {str(a.get("name") or "").lower() for a in v.get("proxied_apps") or []
            if isinstance(a, dict) and str(a.get("enabled", True)).lower() not in OFF}
    served = {f[:-5] for f in have}
    why = "; ".join(whys)
    state.update(running=chosen, why=why,
                 failed={n: (why or "not in the set nginx was given") for n in sorted(want - served)})
    try:
        save_apps_state(state, **kw)
    except OSError:
        pass
    return chosen
