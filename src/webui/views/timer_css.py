LONGEST = 7 * 86400


def _seconds(value, default):
    """Purpose: a query key read as whole seconds within a week.
    Inputs:  value — str or None; default — int used when it is not a number.
    Returns: int from 0 to LONGEST.
    Fails:   never.
    Feeds:   timer_css."""
    try:
        return min(LONGEST, max(0, int(value)))
    except (TypeError, ValueError):
        return default


def timer_css(query):
    """Purpose: the two delays of a page's session warning as a stylesheet (GET /static/timer.css), since the strict
             Content-Security-Policy allows no inline style and the console sends no script (manual 1.8.2): the
             warning appears after `warn` seconds and its bar runs down over `shown` seconds.
    Inputs:  query — dict: warn, shown (seconds, as base.html writes them from session_ends).
    Returns: CSS str; a key that is not a number gives a warning that never shows by itself (a week away).
    Fails:   never.
    Feeds:   handler.Handler.handle_request, devpreview/dev_handler."""
    warn, shown = _seconds(query.get("warn"), LONGEST), _seconds(query.get("shown"), 60)
    return (f".session-warn{{animation-delay:{warn}s}}\n"
            f".session-warn .session-left{{animation-delay:{warn}s;animation-duration:{shown}s}}\n")
