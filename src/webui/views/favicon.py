import os

from webui.views.css import CSS_FILE

FAVICON_FILE = os.path.join(os.path.dirname(CSS_FILE), "favicon.svg")


def favicon():
    """Purpose: The browser tab's icon: fabric's symbol (static/webui-app/favicon.svg), light and dark.
    Inputs:  none.
    Returns: SVG str (read once, then kept).
    Fails:   OSError if the file is missing (an incomplete install).
    Feeds:   src/webui/handler.Handler.handle_request (GET /static/favicon.svg); the dev preview's."""
    global _FAVICON
    try:
        return _FAVICON
    except NameError:
        with open(FAVICON_FILE, encoding="utf-8") as f:
            _FAVICON = f.read()
        return _FAVICON
