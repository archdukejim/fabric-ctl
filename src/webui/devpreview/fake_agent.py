import re

from webui.devpreview.fabric_rules import ValidationError, required_permission
from webui.devpreview.fake_account import fake_account
from webui.devpreview.fake_apps import fake_apps
from webui.devpreview.fake_backup import fake_backup
from webui.devpreview.fake_directory import fake_directory
from webui.devpreview.fake_dns import fake_dns
from webui.devpreview.fake_links import fake_links
from webui.devpreview.fake_groups import fake_groups
from webui.devpreview.fake_machines import fake_machines
from webui.devpreview.fake_ous import fake_ous
from webui.devpreview.fake_tree import fake_tree
from webui.devpreview.fake_grants import fake_grants
from webui.devpreview.fake_ipam import fake_ipam
from webui.devpreview.fake_misc import fake_misc
from webui.devpreview.fake_network import fake_network
from webui.devpreview.fake_pending import fake_pending
from webui.devpreview.fake_reads import fake_reads
from webui.devpreview.fake_themes import fake_themes


def _read_groups(state, who, route, body):
    """Purpose: The groups' reads (fake_groups with no body: GET).
    Inputs:  as fake_groups'.
    Returns: fake_groups' answer, or None.
    Fails:   ValidationError (no such group).
    Feeds:   fake_agent."""
    return fake_groups(state, who, route, None)


def _read_machines(state, who, route, body):
    """Purpose: The computers' reads (fake_machines with no body: GET).
    Inputs:  as fake_machines'.
    Returns: fake_machines' answer, or None.
    Fails:   ValidationError "no machine <name> in the domain".
    Feeds:   fake_agent."""
    return fake_machines(state, who, route, None)


def _read_ous(state, who, route, body):
    """Purpose: The OU tree's read (fake_ous with no body: GET).
    Inputs:  as fake_ous'.
    Returns: fake_ous' answer, or None.
    Fails:   never.
    Feeds:   fake_agent."""
    return fake_ous(state, who, route, None)


def _read_tree(state, who, route, body):
    """Purpose: The directory browser's read (fake_tree with no body: GET).
    Inputs:  as fake_tree's.
    Returns: fake_tree's answer, or None.
    Fails:   ValidationError "no OU <path>", a whole-domain search too short.
    Feeds:   fake_agent."""
    return fake_tree(state, who, route, None)


def _read_grants(state, who, route, body):
    """Purpose: The grants' reads (fake_grants with no body: GET).
    Inputs:  as fake_grants'.
    Returns: fake_grants' answer, or None.
    Fails:   ValidationError "no grant <name>", "no person <uid>".
    Feeds:   fake_agent."""
    return fake_grants(state, who, route, None)


# as agent/one_thing: a read of one thing refused because it is not there answers 404 (2.1.8.21)
MISSING = re.compile(r"^no (person|group|machine|grant) \S+( in .*)?$|^no such site: \S+$")


def _one_thing(route):
    """Purpose: Whether a GET reads one person, computer, group, grant or site's plan (the routes 2.1.8.21 answers
             404 for; a site's: 1.10.4.40.1).
    Inputs:  route — segments after /v1/.
    Returns: bool.
    Fails:   never.
    Feeds:   fake_agent."""
    return (len(route) == 2 and route[0] in ("people", "groups", "machines")) or (
        len(route) == 3 and route[:2] == ["domain", "grants"]) or (
        route[:1] == ["networks"] and len(route) in (2, 3)) or (route[:2] == ["ipam", "options"] and len(route) > 2)


def fake_agent(state, who, method, route, body):
    """Purpose: The dev preview's stand-in for fabric-agent: one /v1/ request answered from the in-memory sample data,
             with the agent's own permission check (fabriclib's table) against the preview's person, so a page shown
             `--as` a bundle is refused as the real agent refuses it.
    Inputs:  state — DevState; who — {"user", "perms"}; method — "GET" or "POST"; route — the segments after /v1/;
             body — dict (the JSON body).
    Returns: (status, answer): 200 with the route's answer; 400 {"error"} for a refusal (ValidationError), 404 with
             it for a read of one thing that is not there (2.1.8.21); 403
             {"error": "you need the permission …"} or "not allowed"; 404 {"error": "not found"}.
    Fails:   never for refusals; a bug in a fake area propagates (the preview's request fails, shown in its log).
    Feeds:   fake_connection.FakeConnection.request."""
    try:                                   # themes: not in the agent's own table yet (1.8.6.NEW-modern-look)
        answer = fake_themes(state, who, method, route, body or {})
    except ValidationError as exc:
        answer = 400, {"error": str(exc)}
    if answer is not None:
        return answer
    need = required_permission(method, route) if required_permission else "session"
    if need is None:
        return 403, {"error": "not allowed"}
    if need != "session" and need not in who["perms"]:
        return 403, {"error": f"you need the permission {need}"}
    def ipam_post(s, w, r, b):             # the address manager's changes (1.10.4.40)
        return fake_ipam(s, w, "POST", r, b)

    def ipam_get(s, w, r, b):
        return fake_ipam(s, w, "GET", r, b)

    def run(change, change_body):          # a held change at Apply: the same fake route as a direct call
        for area in (fake_apps, ipam_post, fake_account, fake_dns, fake_links, fake_machines, fake_ous, fake_tree,
                     fake_grants, fake_directory, fake_groups, fake_network, fake_misc):
            answer = area(state, who, change, change_body)
            if answer is not None:
                return answer
        raise ValidationError("not found")

    try:
        held = fake_pending(state, who, method, route, body, run)
        if held is not None:
            return 200, held
        for area in ((fake_apps, fake_backup, ipam_get, fake_account, fake_reads, _read_groups, _read_machines,
                      _read_ous, _read_tree, _read_grants)
                     if method == "GET" else (fake_apps, fake_backup, ipam_post, fake_account, fake_dns, fake_links,
                                              fake_machines, fake_ous, fake_tree, fake_grants, fake_directory,
                                              fake_groups, fake_network, fake_misc)):
            answer = area(state, who, route, body)
            if answer is not None:
                return 200, answer
    except ValidationError as exc:
        if method == "GET" and _one_thing(route) and MISSING.match(str(exc)):     # 2.1.8.21, as the agent
            return 404, {"error": str(exc)}
        return 400, {"error": str(exc)}
    return 404, {"error": "not found"}
