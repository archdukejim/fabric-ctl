from webui.views.render_page import render_page


def ended_page(back, minutes):
    """Purpose: the page a window shows once its own timer ran out while the session was still in use in another
             window (manual 1.8.2): no data of the page that was open, and a way back to it.
    Inputs:  back — the page that was open (a local path); minutes — the idle limit in minutes.
    Returns: HTML str (no frame: nothing of the signed-in console).
    Fails:   jinja2 errors propagate.
    Feeds:   session/session_ended."""
    return render_page("ended", back=back, minutes=minutes)
