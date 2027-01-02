import time
import urllib.parse

from webui import agentclient as actions
from webui import views
from webui.routes.account_page import account_page
from webui.routes.bind9_page import bind9_page
from webui.routes.devices_page import devices_page
from webui.routes.directory_page import directory_page
from webui.routes.finish_setting_up import finish_setting_up
from webui.routes.computers_page import computers_page
from webui.routes.access_page import access_page
from webui.routes.groups_page import groups_page
from webui.routes.one_site import ONE_SITE
from webui.routes.kerberos_page import kerberos_page
from webui.routes.lifetimes_page import lifetimes_page
from webui.routes.ous_page import ous_page
from webui.routes.tree_page import tree_page
from webui.routes.dns_filter_page import dns_filter_page
from webui.routes.moved_to import moved_to
from webui.routes.networks_page import networks_page
from webui.routes.networks_scan_page import networks_scan_page
from webui.routes.openbao_page import openbao_page
from webui.routes.options_page import options_page
from webui.routes.people_page import people_page
from webui.routes.radius_page import radius_page
from webui.routes.relaxations import relaxations
from webui.routes.roles_page import roles_page
from webui.routes.policies_page import policies_page
from webui.routes.settings_page import settings_page
from webui.routes.stepca_page import stepca_page
from webui.routes.apps_page import apps_page
from webui.routes.theme_files import theme_files
from webui.routes.theme_page import theme_page
from webui.routes.backups_page import backups_page
from webui.session.page_context import page_context
from webui.routes.note_kept import note_kept

SIGNED_IN = "Signed in again. Repeat the change: it needs a sign-in from the last 5 minutes."


def _overview(h, sess, ctx, path):
    """Purpose: The Overview entry's pages: Health (/), Doctor, Updates.
    Inputs:  h — the request handler; sess — the session; ctx — page context; path — "/", "/overview/doctor" or
             "/overview/updates".
    Returns: the page sent (Health: the host changes fabric may make, the host's reminders as kept (1.8.9.2) and,
             until the setup wizard is finished, Finish setting up — its first view in a sign-in opens the wizard
             instead, 303 to /settings).
    Fails:   agent errors propagate to handle_request.
    Feeds:   get_page."""
    if path == "/overview/doctor":
        return h.send(200, views.overview(ctx, page=path))
    if path == "/overview/updates":
        try:
            images = note_kept(ctx, actions.updates_read(), "updates", path)["rows"]
        except (actions.AgentError, actions.ValidationError):
            images = None
        return h.send(200, views.overview(ctx, images=images, page=path))
    wizard, open_now = finish_setting_up(h, sess, ctx)
    if open_now:                                   # the first Overview of a sign-in opens the wizard (1.8.5.3)
        return h.redirect("/settings")
    state = note_kept(ctx, actions.overview_read(), "overview", path)
    if state.get("reminders") is not None:         # as kept, up to one refresh old (1.8.9.2, 2.1.6.69)
        ctx["reminders"] = state["reminders"]
        # when they were read: the kept Overview's time, or now for one read live (1.8.9.7)
        ctx["reminders_at"] = (state.get("kept") or {}).get("at") or time.time()
        with h.app.lock:                           # the session's other pages follow
            if sess.get("sid") in h.app.sessions:
                h.app.sessions[sess["sid"]]["reminders"] = ctx["reminders"]
                h.app.sessions[sess["sid"]]["reminders_at"] = ctx["reminders_at"]
    return h.send(200, views.overview(ctx, state["services"], actions.host_changes(),
                                      actions.relaxed_settings(), actions.cert_warnings(), None, "", wizard,
                                      sizing=_sizing(), apps=_apps(ctx), jobs=_jobs()))


def _apps(ctx):
    """Purpose: the Overview's Proxied apps tiles (manual 1.8.10.13), for someone who may see them: a failure to ask
             leaves them out, never the page.
    Inputs:  ctx — page context (perms).
    Returns: agentclient.apps_overview()'s apps, or None (no proxy:read, or the agent did not answer).
    Fails:   AuthError propagates.
    Feeds:   get_page (/)."""
    if "proxy:read" not in (ctx.get("perms") or ()):
        return None
    try:
        return actions.apps_overview()["apps"]
    except (actions.AgentError, actions.ValidationError, actions.PermissionDenied):
        return None


def _jobs():
    """Purpose: the Overview's Scheduled jobs card (manual 1.8.9.NEW-job-runs): a failure to ask leaves the card out,
             never the page.
    Inputs:  none.
    Returns: agentclient.job_runs()'s dict, or None.
    Fails:   AuthError and PermissionDenied propagate.
    Feeds:   get_page (/)."""
    try:
        return actions.job_runs()
    except (actions.AgentError, actions.ValidationError):
        return None


def _sizing():
    """Purpose: the Overview's Sizing card (manual 1.8.8.8): a failure to ask leaves the card out, never the page.
    Inputs:  none.
    Returns: agentclient.sizing()'s dict, or None.
    Fails:   AuthError and PermissionDenied propagate.
    Feeds:   get_page (/)."""
    try:
        return actions.sizing()
    except (actions.AgentError, actions.ValidationError):
        return None


def _rest(path, prefix):
    """Purpose: The one URL-decoded segment after a prefix (/8021x/devices/<name>), or None.
    Inputs:  path — str; prefix — str ending in "/".
    Returns: str or None (no segment, or more than one).
    Fails:   never.
    Feeds:   get_page."""
    rest = path[len(prefix):] if path.startswith(prefix) else ""
    return urllib.parse.unquote(rest) if rest and "/" not in rest else None


def get_page(h, sess, path, query):
    """Purpose: Route a signed-in GET to its page (the navigation of manual 1.8.6.4); an old address answers with a
             redirect to its new one (moved_to).
    Inputs:  h — the request handler (send, redirect, deny); sess — dict from find_session; path — str; query — dict
             (view, zone, device, name, slot, step, the query log's search as each page uses them).
    Returns: 303 to the new address of a page that moved; 200 page: Overview (/, /overview/doctor,
             /overview/updates, /audit), DNS (/dns/zones, /dns-filter), DHCP (/networks[/export|/scan|/options],
             1.10.4.40.1; /kea), PKI (/pki, /pki/acme, /pki/lifetimes),
             Directory (/directory, /directory/people|groups|computers[/_new|/<name>], /directory/computers/_groups,
             /directory/ous[?ou=<path>], /directory/tree[?ou=<path>&…] (Browse, 1.8.8.4),
             /directory/access[/_new|/<name>],
             /directory/kerberos,
             /directory/policies[/gpo|/sudo]), 802.1X
             (/8021x, /8021x/decisions, /8021x/guides, /8021x/devices[/_new|/<name>], /8021x/roles[/_new|/<name>]),
             Proxied apps (/apps[/<name>], 1.8.10.12),
             Secrets
             (/secrets[/<view>]),
             Settings (/settings, /settings/export, /settings/sign-in, /settings/backups[/download/<file>], 1.3.7.9),
             My account (/account, /account/groups,
             1.8.6.6), the theme builder (/theme; /theme/colours.css and /theme/icon.svg, which each page loads), a job
             (/jobs/<id>), a page's pending changes and queue (/changes/<page id>, 1.8.6.5); 303
             from / to the first page they may see for a person who may not see the Overview (My account for one
             with no fabric role); 403 for a navigation page whose permission they lack (checked here too, not only
             by fabric-agent: a page that reads nothing, such as Doctor, would otherwise show; a person's or a
             group's page and Add person or Create group are their list's).
             404 "This console shows only this site; …" for the views of other sites (/sites/<name>, /federation,
             /directory/sites[/<name>], 1.8.6.14).
    Fails:   404 for any other path; agent errors propagate to handle_request (400, redirect to /login, 403, 503).
    Feeds:   handler.Handler.handle_request.
    """
    new = moved_to(path, query)
    if new:
        return h.redirect(new)
    if (path.startswith("/sites/") or path in ("/federation", "/directory/sites")
            or path.startswith("/directory/sites/")):       # views of other sites: not in this console (1.8.6.14)
        return h.deny(404, ONE_SITE + ".")
    if path == "/theme/colours.css" or path == "/theme/icon.svg":    # what each page loads beside itself (1.8.6.16)
        return theme_files(h, sess, path, query)
    ctx = page_context(sess)
    if query.get("signed_in") and not ctx.get("flash"):     # back from a step-up sign-in: a fixed text, not the query's
        ctx["flash"] = {"ok": SIGNED_IN}
    if path == "/" and "status:read" not in ctx["perms"]:    # the Overview is not theirs: their first page
        return h.redirect(views.nav_menu(set(ctx["perms"]), None)[0]["href"])
    shown = views.PENDING_PAGES.get(_rest(path, "/changes/") or "", path)   # a Review: the page it reviews
    for listing in ("/directory/people", "/directory/groups", "/directory/computers", "/directory/access",
                    "/directory/policies", "/8021x/devices", "/8021x/roles", "/apps"):
        if path.startswith(listing + "/"):
            shown = listing
    if path.startswith("/8021x/clients/") or path.startswith("/8021x/people/"):
        shown = "/8021x"
    if path.startswith("/settings/backups/"):              # a bundle's download: Backups' (1.3.7.9)
        shown = "/settings/backups"
    if path in ("/networks/scan", "/networks/export"):     # pages of Networks (1.10.4.40.1)
        shown = "/networks"
    if path.startswith("/pki/issued/") or path.startswith("/pki/acme/"):
        shown = "/pki/acme" if path.startswith("/pki/acme/") else "/pki"
    need = next((n for _, _, pages in views.NAV for href, _, n in pages if href == shown and n), None)
    if need and not set(need) & set(ctx["perms"]):            # a navigation page's own permission (1.8.6.4)
        return h.deny(403, f"You need the permission {' or '.join(need)} to see this page.")
    if path == "/" or path == "/overview/doctor" or path == "/overview/updates":
        return _overview(h, sess, ctx, path)
    if path == "/account" or path == "/account/groups":
        return account_page(h, ctx, path)
    if path == "/audit":
        return h.send(200, views.audit(ctx, actions.read_audit()))
    if path.startswith("/jobs/") and path.count("/") == 2:
        return h.send(200, views.job_page(ctx, actions.read_job(path[len("/jobs/"):])))
    if path == "/dns/zones":
        return bind9_page(h, ctx, query)
    if path == "/dns-filter":
        return dns_filter_page(h, ctx, query)
    if path == "/networks" or path == "/networks/export" or path == "/networks/rules":
        return networks_page(h, ctx, path, query)
    if path == "/networks/scan":
        return networks_scan_page(h, ctx, query)
    if path == "/networks/options":
        return options_page(h, ctx, query)
    if path == "/kea":
        return h.send(200, views.kea(ctx, actions.dhcp_overview()))
    if path == "/pki":
        view = query.get("view", "ca")
        return stepca_page(h, ctx, "ca" if view == "acme" else view, device=query.get("device", ""),
                           source=query.get("source", ""))
    if path == "/pki/acme":
        return stepca_page(h, ctx, "acme")
    if path == "/pki/lifetimes":
        return lifetimes_page(h, ctx)
    if _rest(path, "/pki/issued/"):
        return stepca_page(h, ctx, "cert", serial=_rest(path, "/pki/issued/"))
    if _rest(path, "/pki/acme/"):
        return stepca_page(h, ctx, "machine", serial=_rest(path, "/pki/acme/"))
    if path == "/directory":
        return directory_page(h, ctx)
    if path == "/directory/people" or path.startswith("/directory/people/"):
        return people_page(h, ctx, path, query)
    if path == "/directory/groups" or path.startswith("/directory/groups/"):
        return groups_page(h, ctx, path, query)
    if path == "/directory/access" or path.startswith("/directory/access/"):
        return access_page(h, ctx, path, query)
    if path == "/directory/kerberos":
        return kerberos_page(h, ctx)
    if path == "/directory/ous":
        return ous_page(h, ctx, query)
    if path == "/directory/tree":
        return tree_page(h, ctx, query)
    if path == "/directory/computers" or path.startswith("/directory/computers/"):
        return computers_page(h, ctx, path, query)
    if path == "/directory/policies" or path == "/directory/policies/gpo" or path == "/directory/policies/sudo":
        return policies_page(h, ctx, path, query)
    if path == "/8021x/devices" or _rest(path, "/8021x/devices/"):
        return devices_page(h, ctx, path)
    if path == "/8021x/roles" or _rest(path, "/8021x/roles/"):
        return roles_page(h, ctx, path)
    if path == "/apps" or _rest(path, "/apps/"):           # Web server · Proxied apps (1.8.10.12)
        return apps_page(h, ctx, path)
    if path == "/8021x" or path == "/8021x/decisions" or path == "/8021x/guides":
        view = {"/8021x": "overview", "/8021x/decisions": "decisions"}.get(path)
        view = view or (query.get("view") if query.get("view") in ("switches", "windows") else "switches")
        guides = actions.radius_guides() if view in ("switches", "windows") else None
        return h.send(200, views.freeradius(ctx, actions.radius_overview(), view=view, guides=guides))
    if path.startswith("/8021x/clients/") or path.startswith("/8021x/people/"):
        return radius_page(h, ctx, path)
    if path == "/secrets":
        return openbao_page(h, ctx, {**query, "view": "status"})
    if _rest(path, "/secrets/") in views.OPENBAO_VIEWS:
        return openbao_page(h, ctx, {**query, "view": _rest(path, "/secrets/")})
    if _rest(path, "/changes/") in views.PENDING_PAGES:      # a page's Review and queue (1.8.6.5)
        return h.send(200, views.changes(ctx, actions.pending_page(_rest(path, "/changes/"))))
    if path == "/settings/backups" or path.startswith("/settings/backups/"):
        return backups_page(h, sess, ctx, path, query)
    if path == "/settings" or path == "/settings/export":
        return settings_page(h, sess, ctx, path, query)
    if path == "/theme":                                     # the theme builder (1.8.6.16)
        return theme_page(h, sess, ctx, query)
    if path == "/settings/sign-in":
        return h.send(200, views.security(ctx, actions.security_layers(), relaxed=relaxations(ctx)))
    return h.deny(404, "Not found.")
