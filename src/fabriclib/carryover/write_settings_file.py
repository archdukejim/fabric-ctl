import os

import yaml

from fabriclib.carryover.carried_settings import carried_settings
from fabriclib.carryover.parts import WORK_DIR

NAME = "vars.yaml"
HEAD = ("# fabric carry-over (manual 1.3.7.16): the old install's settings, for `sudo fabricctl setup --file` on "
        "the new one.\n# Left out: the domain, the AD domain, the host's own name and addresses. Setup asks for "
        "them.\n")


def write_settings_file(old, parts, work_dir=WORK_DIR):
    """Purpose: the carry-over's `settings` part (manual 1.3.7.NEW-file): the settings file setup is run with, written
             root-only. A file that is there already and differs is the operator's (edited, or of another
             source): it is left.
    Inputs:  old — the source's vars.yaml; parts — the parts run before setup (carried_settings); work_dir — the
             folder (made 0700).
    Returns: {"path", "state": "written" | "same" | "kept", "settings": how many, "left": [names left out]}.
    Fails:   OSError.
    Feeds:   carryover/run_carry_over_command."""
    kept, left = carried_settings(old, parts)
    text = HEAD + yaml.safe_dump(kept, sort_keys=False, default_flow_style=False, allow_unicode=True)
    os.makedirs(work_dir, mode=0o700, exist_ok=True)
    path = os.path.join(work_dir, NAME)
    state = "written"
    if os.path.exists(path):
        with open(path) as f:
            state = "same" if f.read() == text else "kept"
    if state == "written":
        fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.replace(path + ".tmp", path)
    return {"path": path, "state": state, "settings": len(kept), "left": left}
