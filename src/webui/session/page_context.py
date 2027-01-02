from webui import agentclient as actions
from webui.views.constants import BACKUPS, PENDING_PAGES


def page_context(sess):
    """Purpose: The page context every view needs: who is signed in, the CSRF token, their permissions and the
             installed version.
    Inputs:  sess — dict from find_session.
    Returns: {'user': str, 'csrf': str, 'perms': list (with BACKUPS for a Domain Admin, 1.3.7.9), 'version':
             actions.version_info(), 'reminders': the host's
             reminders from the sign-in (finish_login; list of {kind, text}), 'reminders_at': when they were read
             (epoch seconds; None before any), 'sizing_at': when the banner's sizing was worked out (ISO, ""),
             'session': when the session ends if it is not used again (session_ends' dict, with 'path': the page
             asked for, to come back to; None when the session says no end: no timer on the page),
             'flash': the last action's message
             ({"ok"} or {"err"}, Handler.back; None), 'colours': the address of the person's theme's stylesheet
             (1.8.6.16; "" for the shipped one), 'icon': the browser tab's,
             'preview': True only in the dev preview (its banner),
             'pending': {navigation page path: {"id", "pending", "running"}} (Apply per page, 1.8.6.5: the person's
             own pending changes, and whether an apply of the page is running; empty when fabric-agent cannot say),
             'pending_counts': {path: pending} (the navigation's marks; no site selector: one site per console,
             1.8.6.14), 'sizing_banner': the critical sizing alerts for someone with
             settings:admin (1.8.8.8; [] otherwise)}.
    Fails:   agent errors (ValidationError, AuthError, PermissionDenied, AgentError) from version_info propagate to
             handle_request (400, redirect to /login, 403, 503).
    Feeds:   every route in src/webui/routes → every page in src/webui/views.
    """
    try:
        counts = actions.pending_counts()
    except (actions.AgentError, actions.ValidationError, actions.PermissionDenied):
        counts = {}                       # the frame without its pending marks: the page itself still works
    pending = {PENDING_PAGES[k]: {"id": k, **v} for k, v in counts.items() if k in PENDING_PAGES}
    perms = (sess.get("perms") or []) + ([BACKUPS] if sess.get("domain_admin") else [])   # Backups (1.3.7.9)
    try:
        version = actions.shown_theme()["version"]
    except (actions.AgentError, actions.ValidationError, actions.PermissionDenied):
        version = ""                      # the shipped colours: a theme is never a reason for no page
    return {"user": sess["user"], "csrf": sess["csrf"], "perms": perms,
            "version": actions.version_info(), "reminders": sess.get("reminders") or [],
            "reminders_at": sess.get("reminders_at"),
            "session": dict(sess["ends"], path=sess.get("path") or "") if sess.get("ends") else None,
            "flash": sess.get("flash"), "colours": f"/theme/colours.css?v={version}" if version else "",
            "icon": f"/theme/icon.svg?v={version}" if version else "/static/favicon.svg",
            "preview": bool(sess.get("preview")), "pending": pending,
            "pending_counts": {path: p["pending"] for path, p in pending.items()},
            "sizing_banner": actions.sizing_banner(sess["user"], sess.get("perms") or []),
            "sizing_at": actions.sizing_banner_at(sess["user"])}
