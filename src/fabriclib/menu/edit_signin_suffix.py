import os

from fabriclib.common.ask import ask
from fabriclib.common.console import BOLD, GREEN, NC, RED
from fabriclib.common.errors import ValidationError
from fabriclib.menu.save_menu_change import menu_actor
from fabriclib.samba.change_signin_suffix import change_signin_suffix

CHOICES = {"s": ("set", "People's suffix (everyone's long name moves to it): "),
           "a": ("add", "A suffix the domain also accepts: "),
           "r": ("remove", "The suffix to remove: ")}


def edit_signin_suffix(data):
    """Purpose: the menu's screen for the sign-in suffixes (manual 1.6.3.21): the suffix people's long names take,
             `<name>@<suffix>`, and the others the domain accepts; set, add, remove one, or clear them all. Each
             change goes through the command's own unit (samba/change_signin_suffix: its checks, the vars lock, the
             audit), and goes live at the menu's apply.
    Inputs:  data — the vars working copy: its two settings are kept in step with what the unit saved, so a later
             save of the menu's does not undo them.
    Returns: None when "b" is picked.
    Fails:   a refusal is shown, not raised (nothing saved); OSError saving; EOFError from input().
    Feeds:   run_vars_menu (menu 7)."""
    message = ""
    while True:
        os.system("clear")
        suffix, extras = data.get("ad_signin_suffix") or "", data.get("ad_signin_suffixes_extra") or []
        print(f"{BOLD}--- Sign-in Suffix ---{NC}\n")
        print(f"  A person signs in as jim, or as jim@{suffix or data.get('ad_domain') or '<AD domain>'}\n")
        print(f"  People's suffix: {GREEN}{suffix or 'none'}{NC}")
        print(f"  Also accepted:   {GREEN}{', '.join(extras) or 'none'}{NC}")
        if message:
            print(f"\n{message}")
        print(f"\n  {BOLD}s{NC}) Set people's suffix\n  {BOLD}a{NC}) Add a suffix the domain also accepts")
        print(f"  {BOLD}r{NC}) Remove a suffix\n  {BOLD}c{NC}) Clear them all\n  {BOLD}b{NC}) Back to Main Menu")
        choice = ask("menu.signin.option", "\nSelect an option: ").lower()
        if choice == "b":
            return
        if choice not in ("s", "a", "r", "c"):
            message = ""
            continue
        action, prompt = CHOICES.get(choice, ("clear", ""))
        name = ask("menu.signin.suffix", prompt) if prompt else ""
        try:
            done = change_signin_suffix(menu_actor(), action, name, source="menu")
        except ValidationError as e:
            message = f"{RED}Refused, nothing changed: {e}{NC}"
            continue
        data["ad_signin_suffix"], data["ad_signin_suffixes_extra"] = done["suffix"], done["extras"]
        message = ("Saved: it goes live at the menu's apply." if done["changed"]
                   else "Nothing to change: the settings were so already.")
