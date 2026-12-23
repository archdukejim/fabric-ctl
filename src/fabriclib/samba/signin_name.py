def signin_name(short, current, suffix, ad_domain, extras=(), removed=()):
    """Purpose: the pass over people's one rule (manual 1.6.3.21): the long name a person should have, and whether
             fabric may set it. A name fabric or Samba gave follows the suffix; a name an administrator set by hand
             is left alone. With no suffix set and none being removed it changes nothing, so an install that never
             sets one is untouched (it acts on the setting being there, never on its absence).
    Inputs:  short — str, the person's short name (sAMAccountName); current — str, their userPrincipalName now
             ("" or None: none set); suffix — str, the suffix people get ("" for none); ad_domain — str, the AD
             domain (the realm in lower case: Samba's own form is `<short>@<ad_domain>`); extras — the other
             suffixes the domain accepts; removed — suffixes being removed in this apply, whose people move first.
             Names are compared without case.
    Returns: (action, name): ("set", the long name to write) when it differs from the one they have;
             ("same", current) when they have it already or nothing is to change; ("hand", current) when the name
             was set by hand and is left as it is (listed in the apply's output).
    Fails:   never.
    Feeds:   the DC's pass over people (containers/samba), the person made new (the name they are given)."""
    low_short = str(short or "").strip().lower()
    now = str(current or "").strip()
    wanted_domain = str(suffix or "").strip().lower()
    realm = str(ad_domain or "").strip().lower()
    gone = {str(x or "").strip().lower() for x in removed}
    if not wanted_domain and not gone:
        return ("same", now)                                   # no suffix, none leaving: nothing is fabric's to do
    local, _, domain = now.rpartition("@")
    domain = domain.lower()
    if now and local.lower() != low_short:
        return ("hand", now)                                   # another name before the @: someone chose it
    ours = {realm, wanted_domain} | {str(x or "").strip().lower() for x in extras} | gone
    if now and domain not in ours:
        return ("hand", now)                                   # a suffix fabric never had
    if not wanted_domain and now and domain not in gone:
        return ("same", now)                                   # cleared: only those on the leaving suffix move
    wanted = f"{short}@{wanted_domain or realm}"
    return ("same", now) if now.lower() == wanted.lower() else ("set", wanted)
