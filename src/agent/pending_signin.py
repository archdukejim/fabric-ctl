SIGNIN_CHANGES = {"set": "Set the sign-in suffix to {}", "add": "Also accept the sign-in suffix {}",
                  "remove": "Remove the sign-in suffix {}", "clear": "Clear the sign-in suffixes"}


def signin_suffix_change(body):
    """Purpose: A held change of the sign-in suffixes in a sentence (manual 1.6.3.21), for the pending list.
    Inputs:  body — the change's body (action, suffix).
    Returns: str; "Change the sign-in suffixes" for an action that is none of the four (refused at Apply).
    Fails:   never.
    Feeds:   agent/pending_thing (describe_change)."""
    suffix = str(body.get("suffix") or "").strip().lower()
    return SIGNIN_CHANGES.get(body.get("action"), "Change the sign-in suffixes").format(suffix).strip()


def signin_suffixes_set(v):
    """Purpose: The sign-in suffixes as the settings hold them: what a held change of them is checked against
             (decision 2.1.8.14) and what the Review shows as Was.
    Inputs:  v — vars (ad_signin_suffix, ad_signin_suffixes_extra).
    Returns: {"suffix": str ("" for none), "extras": [str]}.
    Fails:   never.
    Feeds:   agent/pending_thing (thing_state)."""
    extras = v.get("ad_signin_suffixes_extra")
    return {"suffix": str(v.get("ad_signin_suffix") or ""),
            "extras": [str(x) for x in extras] if isinstance(extras, list) else []}
