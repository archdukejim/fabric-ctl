"""The console's one script, as a string."""
import os

_PACKAGE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# static/ beside the package on a host (lib/webui/static); a checkout keeps it in static/webui-app (manual 1.2.2)
SCRIPT_FILE = next((p for p in (os.path.join(_PACKAGE, "static", "session.js"),
                                os.path.join(_PACKAGE, "..", "..", "static", "webui-app",
                                             "session.js")) if os.path.exists(p)),
                   os.path.join(_PACKAGE, "static", "session.js"))


def script():
    """Purpose: The console's one script (static/webui-app/session.js), served as /static/session.js: the session's
                end on the page (decision 2.1.8.71, manual 1.8.2.2).
    Inputs:  none.
    Returns: JavaScript str (read once, then kept).
    Fails:   OSError if the file is missing (an incomplete install).
    Feeds:   src/webui/handler.Handler.handle_request (GET /static/session.js); devpreview/dev_handler."""
    global _SCRIPT
    try:
        return _SCRIPT
    except NameError:
        _SCRIPT = open(SCRIPT_FILE, encoding="utf-8").read()
        return _SCRIPT
