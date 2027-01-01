WARN = 60           # seconds before the end at which a page warns (manual 1.8.2, the session's end on the page)


def session_ends(idle, max_age, created, now):
    """Purpose: when a session that was just used ends if it is not used again, and which limit ends it, for the page's
             own timer (manual 1.8.2: the warning a minute before, the page left at the end).
    Inputs:  idle — the idle limit, seconds (webui_session_idle); max_age — the session's longest life, seconds
             (webui_session_max); created — when the session began (epoch seconds); now — epoch seconds.
    Returns: {"left": whole seconds until the end (0 or more), "by": "idle" (using the console again puts the end
             off) or "max" (nothing does), "warn": seconds from now at which the warning shows (0 or more), "shown":
             seconds the warning is shown for (at most WARN), "minutes": the idle limit in whole minutes, "hours":
             the longest life in hours, as a short number, "idle": the idle limit in whole seconds and "to_max":
             whole seconds until the longest life ends (both for the page's script, which sets the end again after
             "Stay signed in")}.
    Fails:   never.
    Feeds:   session/find_session (the session's "ends"), then page_context and base.html."""
    to_max = max(0, int(max_age - (now - created)))
    left, by = (int(idle), "idle") if idle <= to_max else (to_max, "max")
    return {"left": left, "by": by, "warn": max(0, left - WARN), "shown": min(WARN, left),
            "minutes": max(1, round(idle / 60)), "hours": f"{max_age / 3600:g}", "idle": int(idle), "to_max": to_max}
