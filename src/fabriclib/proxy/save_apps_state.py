import json
import os

from fabriclib.common.paths import APPS_STATE_FILE


def save_apps_state(state, path=APPS_STATE_FILE):
    """Purpose: keep the record of the proxied apps (see load_apps_state), replacing the last one whole.
    Inputs:  state — the record; path — where (tests).
    Returns: None.
    Fails:   OSError from writing.
    Feeds:   proxy/apply_apps, proxy/prestart_apps."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path + ".tmp", "w") as f:
        json.dump(state, f, indent=1, sort_keys=True)
    os.chmod(path + ".tmp", 0o644)
    os.replace(path + ".tmp", path)
