from fabriclib.backup.section_of_key import section_of_key
from fabriclib.carryover.parts import DNS_KEYS, LEFT_OUT, LEFT_OUT_PREFIXES


def carried_settings(old, parts):
    """Purpose: the settings the carry-over gives the new setup (manual 1.3.7.16.2, 1.3.7.NEW-file): the source's
             vars.yaml without the permanent settings, the host's own, what a render makes from them, and the
             `dns` part's, which are merged after setup.
    Inputs:  old — the source's vars.yaml; parts — the parts run before setup: with "settings" every carried
             setting, with "pki" alone only the CA's (its name and lifetimes, which setup checks against the CA
             it finds).
    Returns: (kept, left): kept — dict of settings, in the source's order; left — sorted names left out.
    Fails:   ValueError from section_of_key (a registry error).
    Feeds:   carryover/write_settings_file, carryover/plan_carry_over."""
    kept, left = {}, []
    for key, value in old.items():
        key = str(key)
        if key in LEFT_OUT or key.startswith(LEFT_OUT_PREFIXES) or key in DNS_KEYS:
            left.append(key)
        elif "settings" in parts or ("pki" in parts and section_of_key(key) == "pki"):
            kept[key] = value
    return kept, sorted(left)
