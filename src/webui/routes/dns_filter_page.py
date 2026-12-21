import time
import urllib.parse

from webui import agentclient as actions
from webui import views
from webui.views.constants import DNS_FILTER_SECTIONS
from webui.routes.note_kept import note_kept


# the resolver's log read when the tab is viewed (1.12.3.NEW-read-on-demand): started when it was last read more than
# COLLECT_AFTER seconds ago; the page then refreshes itself every COLLECT_SECONDS, at most COLLECT_TRIES times
COLLECT_AFTER, COLLECT_SECONDS, COLLECT_TRIES = 15, 2, 5
SEARCH = ("client", "name", "blocked", "limit", "own")


def collect_url(section, search, since, tries):
    """Purpose: the address of a view that waits for a read of the resolver's log (1.12.3.NEW-read-on-demand).
    Inputs:  section — "overview" or "querylog"; search — the query log's search (SEARCH's keys); since — the time
             the log had when the read was started (epoch seconds, 0 for never); tries — which wait this is.
    Returns: str, /dns-filter?view=…&<the search>&since=…&tries=….
    Fails:   never.
    Feeds:   dns_filter_page, dns_filter_post (Read the log now)."""
    terms = [("view", section)] + [(k, search[k]) for k in SEARCH if search.get(k)] if section == "querylog" else [
        ("view", section)]
    return "/dns-filter?" + urllib.parse.urlencode(terms + [("since", f"{float(since or 0):.3f}"), ("tries", tries)])


def _collect(section, search, as_of, query):
    """Purpose: what a view of the overview or the query log does about the log's age (1.12.3.NEW-read-on-demand,
             decision 2.1.12.NEW-collect-on-view): a view that waits for a read (`since`) refreshes itself until the
             log's time has moved, COLLECT_TRIES times at most; any other view starts a read when the log was last
             read more than COLLECT_AFTER seconds ago, or never. Nothing here waits for the read.
    Inputs:  section — the section shown; search — the query log's search; as_of — when the log was last read (epoch
             seconds or None); query — the page's query (since, tries).
    Returns: {"reading": bool (a read was started or is awaited), "url": where the page refreshes itself to, or "",
             "failed": why no fresh read is coming ("" for none)}.
    Fails:   AgentError and AuthError propagate; a refusal to start is the "failed" text.
    Feeds:   dns_filter_page."""
    try:
        since, tries = float(query.get("since", "")), int(query.get("tries", "1"))
    except ValueError:
        since, tries = None, 1
    if since is not None and (as_of or 0) <= since + 0.5:           # still as it was when the read was started
        if 1 <= tries < COLLECT_TRIES:
            return {"reading": True, "url": collect_url(section, search, since, tries + 1), "failed": ""}
        return {"reading": False, "url": "", "failed": "The resolver's log could not be read just now; on the host, "
                "systemctl status fabric-dns-log.service says why."}
    if as_of and time.time() - as_of <= COLLECT_AFTER:
        return {"reading": False, "url": "", "failed": ""}
    try:
        actions.collect_log()
    except (actions.ValidationError, actions.PermissionDenied) as e:
        return {"reading": False, "url": "", "failed": f"The resolver's log was not read now: {e}"}
    return {"reading": True, "url": collect_url(section, search, as_of, 1), "failed": ""}


def dns_filter_page(h, ctx, query, sent=None, err=""):
    """Purpose: Render the DNS filter tab (manual 1.12.2.14): overview, lists, rules, the query log, settings.
    Inputs:  h — the request handler (send); ctx — page context; query — dict: view (a DNS_FILTER_SECTIONS id; anything
             else is the overview), the query log's search (client, name, blocked "on", limit, own "on": fabric's own
             queries too, 2.1.12.12), since and tries (a view waiting for a read of the resolver's log: _collect),
             wait (how often the page has refreshed itself while a fresh install's first
             fetch runs, 2.1.2.22); sent — a refused lists Apply's form ({"on", "shown", "version"}, 1.12.3.17), its
             boxes shown as sent while the lists are still as that page showed them, as they are now when they
             changed since; err — why it was refused.
    Returns: the page (200). The overview and the query log start a read of the resolver's log in the background
             when it is older than COLLECT_AFTER seconds, and refresh themselves until it is read (_collect); not
             while a refused form is shown again. Without dns:filter the overview is None (the query log still shows
             with dns:querylog);
             a search the agent refuses (or an own that is not "on" or empty) shows its reason in place of the
             results.
    Fails:   PermissionDenied without either permission (the handler's 403); other agent errors propagate to
             handle_request (redirect to /login, 503).
    Feeds:   get_page (/dns-filter), dns_filter_post (a refused lists Apply)."""
    ids = [s for s, _ in DNS_FILTER_SECTIONS]
    section = query.get("view") if query.get("view") in ids else "overview"
    try:
        overview = note_kept(ctx, actions.dns_filter_overview(), "dns-filter", "/dns-filter")
    except actions.PermissionDenied:
        overview = None
        if section != "querylog":             # with dns:querylog only: the one section it can show
            section = "querylog"
    if sent is not None and (overview or {}).get("lists_version") != sent.get("version"):
        sent = None                            # a stale page: the lists as they are now, not the boxes sent
    search = {k: query.get(k, "") for k in SEARCH}
    log, log_err = None, ""
    if section == "querylog" and search["own"] not in ("", "on"):      # the box sends "on" or nothing (2.1.12.12)
        log_err = f"Show fabric's own queries is on or off, not {search['own'][:40]!r}"
    elif section == "querylog":
        try:
            log = actions.query_log(search["client"], search["name"], search["blocked"] == "on",
                                    search["limit"] or 200, search["own"] == "on")
        except actions.PermissionDenied as e:
            if overview is None:                  # neither dns:filter nor dns:querylog: the page is refused (403)
                raise
            log_err = str(e)
        except actions.ValidationError as e:
            log_err = str(e)
    collect = None
    stats = (overview or {}).get("stats") or {}
    if sent is None and section == "querylog" and log and "off" not in log:
        collect = _collect(section, search, log.get("as_of"), query)
    elif sent is None and section == "overview" and overview and overview.get("on") and "off" not in stats:
        collect = _collect(section, search, stats.get("as_of"), query)
    return h.send(200, views.dns_filter(ctx, section, overview, log, search, "", log_err or err, query.get("wait", 0),
                                        sent=sent, collect=collect))
