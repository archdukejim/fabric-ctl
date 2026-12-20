from fabriclib.common.ask import ask
from fabriclib.common.console import BOLD, GREEN, NC, RED, YELLOW
from fabriclib.common.errors import ValidationError
from fabriclib.common.load_vars import load_vars
from fabriclib.dns.common.is_public_name import is_public_name
from fabriclib.dns.links.add_link import add_link
from fabriclib.dns.links.edit_link import edit_link
from fabriclib.dns.links.list_links import list_links
from fabriclib.dns.links.remove_link import remove_link
from fabriclib.menu.save_menu_change import menu_actor


def _pick(links):
    """Purpose: ask which linked zone is meant.
    Inputs:  links — list_links' answer.
    Returns: the link, or None (said) for a number that is none of them.
    Fails:   EOFError from ask().
    Feeds:   edit_zone_links."""
    choice = ask("menu.zone_links.pick", f"Linked zone (1-{len(links)}): ")
    if not (choice.isdigit() and 1 <= int(choice) <= len(links)):
        print(f"{RED}Pick one of the linked zones.{NC}")
        return None
    return links[int(choice) - 1]


def _servers(old=None):
    """Purpose: ask for the servers of a link.
    Inputs:  old — the link as it is, whose values an empty answer keeps (None: a new link).
    Returns: (addresses as typed, port as typed).
    Fails:   EOFError from ask().
    Feeds:   edit_zone_links."""
    shown = f" [{' '.join(old['addresses'])}]" if old else ""
    addresses = ask("menu.zone_links.addresses", f"Address of the DNS server that answers it, or two{shown}: ")
    port = ask("menu.zone_links.port", f"Port [{old['port'] if old else 53}]: ")
    return addresses or (old["addresses"] if old else ""), port or (old["port"] if old else 53)


def _said(link, verb):
    """Purpose: a link saved, as the menu says it, with what its servers answered.
    Inputs:  link — add_link's or edit_link's answer; verb — "linked" or "changed".
    Returns: None; prints.
    Fails:   never.
    Feeds:   edit_zone_links."""
    print(f"{GREEN}{link['zone']} {verb}: {', '.join(link['addresses'])} port {link['port']}. Apply to publish it.{NC}")
    for line in link["warnings"]:
        print(f"{YELLOW}Warning: {line}{NC}")


def edit_zone_links(data):
    """Purpose: menu for the zones another DNS server answers (manual 1.4.1.14): listed, added, changed and removed
             through the same units as the console and `fabricctl zone-link`.
    Inputs:  data — the vars working copy; its `linked_zones` is refreshed from vars.yaml after a change.
    Returns: None when "b" is picked.
    Fails:   a refusal (ValidationError: the reason) is shown and the menu goes on; EOFError from ask().
    Feeds:   menu/edit_dns ("l")."""
    while True:
        links = list_links(load_vars())
        print(f"\n{BOLD}--- Linked zones: another DNS server answers them ---{NC}")
        for i, e in enumerate(links, 1):
            print(f"  {i}) {e['zone']} -> {', '.join(e['addresses'])} port {e['port']}"
                  + (f" ({e['note']})" if e["note"] else ""))
        if not links:
            print("  none")
        print("\n  a) Link a zone\n  e) Change a link's servers\n  r) Remove a link\n  b) Back")
        choice = ask("menu.zone_links.action", "'a', 'e', 'r' or 'b': ").lower()
        if choice == "b":
            return
        try:
            if choice == "a":
                zone = ask("menu.zone_links.zone", "Zone to link (e.g. lab.home.lan): ").rstrip(".").lower()
                addresses, port = _servers()
                hide = False
                if zone and is_public_name(zone) and not zone.endswith(".arpa"):
                    answer = ask("menu.zone_links.hide_public", "Hide the public name, if this is one? [y/N]: ")
                    hide = answer.lower() == "y"
                _said(add_link(menu_actor(), zone, addresses, port, hide_public=hide), "linked")
            elif choice in ("e", "r") and links:
                link = _pick(links)
                if link and choice == "e":
                    _said(edit_link(menu_actor(), link["zone"], *_servers(link)), "changed")
                elif link:
                    remove_link(menu_actor(), link["zone"])
                    print(f"{GREEN}{link['zone']} is no longer linked. Apply to publish it.{NC}")
        except ValidationError as e:
            print(f"{RED}{e}{NC}")
        data["linked_zones"] = load_vars().get("linked_zones") or []
