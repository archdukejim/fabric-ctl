from webui.views.render_page import render_page

# the nine main colours: (name, label, what a person sees change)
MAINS = [("accent1", "Accent 1", "Buttons, links, symbol"), ("accent2", "Accent 2", "Address records, static"),
         ("accent3", "Accent 3", "Alias records, reserved"), ("bg", "Page", "Page, cards, lines"),
         ("text", "Text", "Headings, body, help"), ("side", "Menu", "The left menu"),
         ("good", "Good", "Healthy, active, set"), ("warn", "Warning", "Locked, pending"),
         ("bad", "Bad", "Failed, remove, blocked")]
# the colours that follow them, by where a person meets them
AREAS = [("Symbol", [("symbol", "Symbol, the f"), ("thread", "Symbol, the thread")]),
         ("Buttons and links", [("button", "Buttons"), ("button-hover", "Buttons, pointed at"),
                                ("button-text", "Button text"), ("link", "Links"), ("focus", "Focus ring"),
                                ("accent-soft", "Behind the selected tab")]),
         ("Cards and text", [("surface", "Cards and top bar"), ("raised", "Pointed-at rows"), ("border", "Lines"),
                             ("field", "Field edges"), ("muted", "Quiet text")]),
         ("Menu", [("side-text", "Menu text"), ("side-on", "Behind the current page"),
                   ("side-on-text", "Current page text")]),
         ("Status", [("good-soft", "Behind good"), ("warn-soft", "Behind warnings"), ("bad-soft", "Behind bad")]),
         ("Charts", [("queries", "Answered, in charts"), ("blocked", "Blocked, in charts")])]


def theme(ctx, whose, mode, shown, checks, palettes, may_save=True, changed=False, own=True,
          problem=""):
    """Purpose: The Theme page (manual 1.8.6.16): a palette, nine main colours with what follows each,
             every colour on its own under Advanced, and the contrast checks; drawn in the theme it shows.
    Inputs:  ctx — page context; whose — "mine" or "site"; mode — "light" or "dark", the colours shown and changed;
             shown — the theme, saved or a draft; checks — its contrast checks by mode; palettes — fabric's, each a
             theme; may_save — False: shown greyed, saying who may; changed — it is a draft, not saved; own — the
             person has a theme of their own; problem — why the saved themes could not be read, or "".
    Returns: HTML str.
    Fails:   Jinja2 errors propagate.
    Feeds:   src/webui/routes/theme_page."""
    follow = {name: "own" if mode in f["own"] else f["from"] for name, f in shown["follow"].items()}
    used = {main: [(name, label) for _, rows in AREAS for name, label in rows if follow[name] == main]
            for main, _, _ in MAINS}
    return render_page("theme", ctx=ctx, page="/theme", whose=whose, mode=mode, theme=shown, colours=shown[mode],
                       checks=checks, failing={m: [c for c in rows if not c["passes"]] for m, rows in checks.items()},
                       palettes=palettes, mains=MAINS, areas=AREAS, follow=follow, used=used, may_save=may_save,
                       changed=changed, own=own, problem=problem)
