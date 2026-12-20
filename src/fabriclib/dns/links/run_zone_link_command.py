import argparse
import sys

from fabriclib.common.errors import ValidationError
from fabriclib.common.load_vars import load_vars
from fabriclib.dns.links.add_link import add_link
from fabriclib.dns.links.list_links import list_links
from fabriclib.dns.links.remove_link import remove_link
from fabriclib.system.apply_changes import apply_changes

USAGE = """usage: fabricctl zone-link list                      the zones another DNS server answers, with its addresses
       fabricctl zone-link add <zone> <address> [<address>] [--port N] [--hide-public]
                                                  send every name at or under a zone to that server
       fabricctl zone-link remove <zone>          stop sending them
  Every change is applied at once unless --no-apply."""


def run_zone_link_command(argv):
    """Purpose: `fabricctl zone-link add | list | remove` — zones another DNS server answers (manual 1.4.1.14); a change
             is applied right away unless --no-apply.
    Inputs:  argv — list of str after "zone-link". add: the zone, one or two IPv4 addresses, --port (default 53),
             --hide-public for a name under a public top-level domain. Reads vars.yaml.
    Returns: exit status: 0 on success, the linked servers' warnings printed on stderr; 1 on a ValidationError or
             OSError ("error: …" on stderr), including a failed apply (last 2000 characters of its output on stderr).
    Fails:   SystemExit 2 from argparse on bad arguments; other exceptions (e.g. yaml.YAMLError) propagate.
    Feeds:   fabriclib/cli.py (`fabricctl zone-link`)."""
    ap = argparse.ArgumentParser(prog="fabricctl zone-link")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    add = sub.add_parser("add", help="link a zone, then apply")
    add.add_argument("zone")
    add.add_argument("addresses", nargs="+", metavar="address", help="the server's IPv4 address, or two")
    add.add_argument("--port", default="53", help="the port it answers on (default 53)")
    add.add_argument("--hide-public", action="store_true",
                     help="link a name under a public top-level domain: it hides the real one from this site's clients")
    rm = sub.add_parser("remove", help="stop linking a zone, then apply")
    rm.add_argument("zone")
    for p in (add, rm):
        p.add_argument("--no-apply", action="store_true", help="only record the change; apply later")
    ap.usage = USAGE.removeprefix("usage: ")    # after the subparsers: they take their prog from it
    args = ap.parse_args(argv)

    try:
        if args.cmd == "list":
            links = list_links(load_vars())
            for e in links:
                at = ", ".join(e["addresses"]) + ("" if e["port"] == 53 else f" port {e['port']}")
                print(f"{e['zone']}: {at}" + (f" (delegated from {e['parent']})" if e["parent"] else ""))
                if e["note"]:
                    print(f"    {e['note']}")
            if not links:
                print("no linked zones")
            return 0
        if args.cmd == "add":
            res = add_link("root", args.zone, args.addresses, args.port, hide_public=args.hide_public)
            print(f"{res['zone']}: linked to {', '.join(res['addresses'])} port {res['port']}")
            for line in res["warnings"]:
                print(f"warning: {line}", file=sys.stderr)
        else:
            print(f"{remove_link('root', args.zone)['zone']}: no longer linked")
        if args.no_apply:
            print("not applied yet: sudo fabricctl --apply")
            return 0
        ok, output = apply_changes("root", "cli")
        if not ok:
            print(output[-2000:], file=sys.stderr)
            raise ValidationError("apply failed; the change is saved but not published (see above)")
        print("applied")
        return 0
    except (ValidationError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
