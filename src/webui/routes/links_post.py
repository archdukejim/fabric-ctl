from webui.routes.held import held, q

PAGE = "/dns/zones?view=links"


def links_post(h, user, parts, form):
    """Purpose: Linked zones (manual 1.4.1.14): add one, change its servers, or remove it, each held for DNS' Apply.
    Inputs:  h — the request handler (back, deny); user — the signed-in person (unused: the hold is the session's);
             parts — URL-decoded segments after /bind9/links/: ['add'] (form zone, addresses, port, hide_public),
             [<zone>, 'update'] (form addresses, port) or [<zone>, 'delete']; form — dict.
    Returns: 303 to Linked zones saying it waits for Apply, or the agent's refusal (said at once: it checks a link when
             it is held).
    Fails:   404 for another path; AgentError, PermissionDenied and AuthError propagate to handle_request.
    Feeds:   post_action (/bind9/links/…)."""
    servers = {"addresses": form.get("addresses", ""), "port": form.get("port", "")}
    if parts == ["add"]:
        return held(h, PAGE, "zone-links", {"zone": form.get("zone", ""), **servers,
                                            "hide_public": bool(form.get("hide_public"))})
    if len(parts) == 2 and parts[1] == "update":
        return held(h, PAGE, "zone-links", {"zone": parts[0], **servers, "edit": True})
    if len(parts) == 2 and parts[1] == "delete":
        return held(h, PAGE, f"zone-links/{q(parts[0])}/delete", {})
    return h.deny(404, "Not found.")
