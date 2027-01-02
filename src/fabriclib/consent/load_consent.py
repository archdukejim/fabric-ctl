import os

import yaml

from fabriclib.consent.common.consent_file import consent_file
from fabriclib.consent.plan_member import NARROWED


def load_consent(config_dir):
    """Purpose: the answers recorded for this install's host-change groups. An answer to a change that a release has
             since made smaller holds for the smaller one too (NARROWED), so an unattended upgrade is not stopped to
             ask for less than was answered.
    Inputs:  config_dir — the install's config folder.
    Returns: {group: {"answer": "yes"|"no", "changes": [str, ...], "when": ISO time, "by": user}}; {} when nothing
             was asked yet. None when the install has no consent.yaml at all (an install set up before consent
             existed, or not set up).
    Fails:   yaml.YAMLError on a malformed file; OSError reading it.
    Feeds:   allowed_to_change, ask_consent, consent_status."""
    path = consent_file(config_dir)
    if not os.path.exists(path):
        return None
    with open(path) as f:
        groups = (yaml.safe_load(f) or {}).get("groups") or {}
    for rec in groups.values():
        have = rec.get("changes") or []
        less = [now for now, before in NARROWED.items() if before in have and now not in have]
        if less:
            rec["changes"] = have + less
    return groups
