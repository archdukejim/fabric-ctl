def local_path(path, default="/"):
    """Purpose: a path given by a request, kept only when it is one of this console's own (never another site's
             address: no open redirect).
    Inputs:  path — what the request gave (a query key or a form field; any type); default — what to use instead.
    Returns: path when it is a str starting with one '/', with no backslash and no control character; else default.
    Fails:   never.
    Feeds:   session/start_login (?next=), session/session_ended, routes/post_action (/session/keep)."""
    if (not isinstance(path, str) or not path.startswith("/") or path.startswith("//") or "\\" in path
            or any(ord(c) < 32 for c in path)):
        return default
    return path
