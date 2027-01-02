import os
import threading
import time

from fabriclib.common.errors import ValidationError
from fabriclib.common.load_vars import load_vars
from fabriclib.theme.read_kept_themes import read_kept_themes
from fabriclib.theme.site_theme_files import read_site_theme_copy

KEEP = 60                   # seconds a read is served without asking again: a restore on the host shows within it
WAIT = 15                   # seconds before Postgres is asked again after it did not answer


class ThemeCache:
    """The themes fabric-agent last read (manual 1.9.8.16): every page of the console asks for one, and none may
    wait for Postgres or fail without it."""

    def __init__(self, read=read_kept_themes, clock=time.monotonic):
        """Purpose: an empty cache.
        Inputs:  read — read_kept_themes; clock — seconds (tests).
        Returns: —.
        Fails:   never.
        Feeds:   THEMES."""
        self.read, self.clock, self.lock = read, clock, threading.Lock()
        self.kept, self.down = {}, (0.0, "")           # {person: (when, themes)}; (asked again from, why)

    def get(self, person):
        """Purpose: the site's theme and a person's, as last read.
        Inputs:  person — the verified token's user, or None for the site's alone.
        Returns: {"site", "mine": theme or None, "problem": why they could not be read now, "" when they were}. Without
                 an answer: what was read before, else the site's copy on the host.
        Fails:   KeyError / OSError when vars.yaml cannot be read.
        Feeds:   agent/theme_routes."""
        key, now = (person or "").lower(), self.clock()
        with self.lock:
            when, themes = self.kept.get(key, (None, None))
            until, why = self.down
        if themes and now - when < KEEP:
            return {**themes, "problem": ""}
        v = load_vars()
        if now >= until:
            try:
                themes = self.read(v.get("site_name") or "", person)
                with self.lock:
                    self.kept[key], self.down = (now, themes), (0.0, "")
                return {**themes, "problem": ""}
            except (ValidationError, OSError) as exc:
                why = str(exc)
                with self.lock:
                    self.down = (now + WAIT, why)
        copy = read_site_theme_copy(os.path.join(v["deploy_base_dir"], "fabric", "config"))
        return {**(themes or {"site": copy, "mine": None}), "problem": why}

    def forget(self, person=None):
        """Purpose: read again at the next ask, after a save.
        Inputs:  person — whose, or None for everyone (the site's theme changed).
        Returns: None.
        Fails:   never.
        Feeds:   agent/theme_routes."""
        with self.lock:
            self.down = (0.0, "")
            if person is None:
                self.kept.clear()
            else:
                self.kept.pop(person.lower(), None)


THEMES = ThemeCache()
