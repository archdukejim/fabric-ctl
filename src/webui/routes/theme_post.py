from webui import agentclient as actions


def _change(form, mode):
    """Purpose: The changes the Theme page's form holds.
    Inputs:  form — c.<colour>, f.<colour> (the main colour it follows, or "own"), name; mode — "light" or "dark".
    Returns: fabriclib.theme.change_theme's arguments; the agent leaves out what does not differ.
    Fails:   never.
    Feeds:   theme_post."""
    return {"mode": mode, "colours": {k[2:]: v for k, v in form.items() if k.startswith("c.")},
            "follow": {k[2:]: v for k, v in form.items() if k.startswith("f.")}, "name": form.get("name", "")}


def theme_post(h, sess, form):
    """Purpose: The Theme page's form (POST /theme/change, manual 1.8.6.NEW-modern-look): every button sends the whole
             form, so what was typed is never lost by pressing another one.
    Inputs:  h — the request handler; sess — the session (theme_drafts); form — for, mode, the changes (_change) and do:
             "preview"; "show:<mode>"; "palette:<name>"; "fix:<colour>:<ground>"; "discard"; "save"; "site" (the person
             uses the site's theme again).
    Returns: 303 to /theme with what was done, or why not; 404 outside the preview or for another button.
    Fails:   AgentError and AuthError propagate to handle_request.
    Feeds:   post_action."""
    if not sess.get("preview"):
        return h.deny(404, "Not found.")
    whose, mode = ("site" if form.get("for") == "site" else "mine"), ("dark" if form.get("mode") == "dark" else "light")
    do, _, detail = form.get("do", "preview").partition(":")
    drafts = sess.setdefault("theme_drafts", {})

    def page(shown=mode):
        return f"/theme?for={whose}&mode={shown}"

    try:
        if do == "discard":
            drafts.pop(whose, None)
            return h.back(page(), msg="Changes discarded.")
        if do == "site" and whose == "mine":
            actions.save_theme("mine", None)
            drafts.pop("mine", None)
            return h.back(page(), msg="The console uses the site's theme.")
        if do not in ("preview", "show", "palette", "fix", "save"):
            return h.deny(404, "Not found.")
        themes = actions.read_themes()
        saved = themes["mine"] or themes["site"] if whose == "mine" else themes["site"]
        now = drafts[whose]["theme"] if whose in drafts else saved
        if do == "palette":
            drafts[whose] = actions.draft_theme(now, {"palette": detail})
            return h.back(page(), msg=f"{detail} is shown, not saved yet.")
        drafted = actions.draft_theme(now, _change(form, mode))
        if do == "fix":
            drafted = actions.draft_theme(drafted["theme"], {"mode": mode, "fix": detail.split(":")})
        if do == "save":
            failing = actions.save_theme(whose, drafted["theme"])["failing"]
            drafts.pop(whose, None)
            what = "The site's theme is saved." if whose == "site" else "Your theme is saved."
            return h.back(page(), msg=what + (f" {failing} pair{'' if failing == 1 else 's'} of colours may be hard to "
                                              "read: see Contrast." if failing else ""))
        if drafted["theme"] == saved:
            drafts.pop(whose, None)
        else:
            drafts[whose] = drafted
        return h.back(page("dark" if detail == "dark" else "light") if do == "show" else page())
    except actions.PermissionDenied:
        return h.back(page(), err="Only Directory Administrators can change the site's theme.")
    except actions.ValidationError as exc:
        return h.back(page(), err=str(exc))
