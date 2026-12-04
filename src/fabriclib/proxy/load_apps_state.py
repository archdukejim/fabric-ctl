import json

from fabriclib.common.paths import APPS_STATE_FILE


def load_apps_state(path=APPS_STATE_FILE):
    """Purpose: the last record of what nginx was given and how each proxied app fared (manual 1.8.10.11): read by
             status, doctor, the console and `fabricctl apps list`.
    Inputs:  path — the record (tests).
    Returns: {"running": "apps.d" | "apps.good" | "none" | "", "why": str, "failed": {name: why},
             "apply": {"when", "who", "ok", "message"}}; empty values when there is none yet or it cannot be read.
    Fails:   never.
    Feeds:   proxy/apply_apps, proxy/prestart_apps."""
    out = {"running": "", "why": "", "failed": {}, "apply": {}}
    try:
        with open(path) as f:
            data = json.load(f)
    except (OSError, ValueError):
        return out
    return {**out, **{k: data[k] for k in out if k in data}} if isinstance(data, dict) else out
