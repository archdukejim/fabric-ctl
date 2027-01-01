from fabriclib.common.ask import ask


def ask_start():
    """Purpose: the setup site's first choice (manual 1.3.7.10): a new install, Guided's questions as before, Restore
             from a backup, or the carry-over from an old install into a new domain (1.3.7.16.4). On the site it is
             three buttons (question_view); at a terminal attached to it, n, r or c.
    Inputs:  none.
    Returns: "new", "restore" or "carry".
    Fails:   never for a bad answer: it is said, and asked again.
    Feeds:   setup/run_setup (once the site is open)."""
    while True:
        answer = ask("setup.start", "[N]ew install, [R]estore from a backup, or [C]arry over from an old install? "
                     "[n]: ", "n").strip().lower()
        if answer in ("n", "new"):
            return "new"
        if answer in ("r", "restore"):
            return "restore"
        if answer in ("c", "carry", "carry over"):
            return "carry"
        print(f"  {answer!r}: n for a new install, r to restore from a backup, c to carry over from an old install")
