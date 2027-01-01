"""A theme's fixed facts (manual 1.8.6.NEW-modern-look): its 30 colours, the nine main ones, and the pairs whose
contrast is measured."""

# the colours' names, as app.css and theme.css have them, in a palette's order
KEYS = ("bg surface raised border field side side-text side-on side-on-text text muted link accent1 accent2 accent3 "
        "accent-soft focus button button-hover button-text good good-soft warn warn-soft bad bad-soft queries "
        "blocked symbol thread").split()
MAINS = ("accent1", "accent2", "accent3", "bg", "text", "side", "good", "warn", "bad")
# what one main colour sets in both modes when changed in one; the page, its text and the menu differ too much
BOTH_MODES = ("accent1", "accent2", "accent3", "good", "warn", "bad")
MODES = ("light", "dark")
NAME_MAX = 40

# (foreground, background, what a person calls it, the least contrast): WCAG 2.2 AA, 4.5 for text, 3 for the rest
PAIRS = (
    ("text", "bg", "Text on the page", 4.5),
    ("text", "surface", "Text on cards", 4.5),
    ("text", "raised", "Text on raised areas", 4.5),
    ("muted", "bg", "Quiet text on the page", 4.5),
    ("muted", "surface", "Quiet text on cards", 4.5),
    ("muted", "raised", "Quiet text on raised areas", 4.5),
    ("link", "surface", "Links on cards", 4.5),
    ("link", "accent-soft", "Selected tab", 4.5),
    ("button-text", "button", "Button text", 4.5),
    ("button-text", "button-hover", "Button text, pointed at", 4.5),
    ("accent2", "surface", "Accent 2 on cards", 4.5),
    ("accent3", "surface", "Accent 3 on cards", 4.5),
    ("side-text", "side", "Navigation text", 4.5),
    ("side-on-text", "side-on", "Current page in navigation", 4.5),
    ("good", "good-soft", "Good status", 4.5),
    ("warn", "warn-soft", "Warning status", 4.5),
    ("bad", "bad-soft", "Bad status", 4.5),
    ("text", "bad-soft", "Text in an alert", 4.5),
    ("bad", "surface", "Remove buttons", 4.5),
    ("accent1", "surface", "Accent 1 on cards", 3),
    ("field", "surface", "Field edges", 3),
    ("focus", "bg", "Focus ring", 3),
    ("queries", "surface", "Answered in charts", 3),
    ("blocked", "surface", "Blocked in charts", 3),
    ("symbol", "surface", "Symbol, the f", 3),
    ("thread", "surface", "Symbol, the thread", 3),
)
