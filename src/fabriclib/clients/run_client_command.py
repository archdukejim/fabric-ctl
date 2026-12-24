import argparse
import getpass
import sys

from fabriclib.clients.add_client import add_client
from fabriclib.clients.client_routes import client_permissions
from fabriclib.clients.list_clients import list_clients
from fabriclib.clients.remove_client import remove_client
from fabriclib.clients.rotate_client import rotate_client
from fabriclib.clients.write_client_secret import FOLDER, write_client_secret
from fabriclib.common.errors import ValidationError
from fabriclib.common.load_vars import load_vars
from fabriclib.common.write_audit import write_audit
from fabriclib.keycloak.keycloak_admin import keycloak_admin
from fabriclib.secrets.load_secrets import load_secrets

USAGE = """usage: fabricctl client add <name> [--role R]... [--description T]
                                                  make a product's client; its secret goes to a root-only file
       fabricctl client list                      the clients, their roles and groups
       fabricctl client show <name>               one client
       fabricctl client rotate <name>             a new secret, to a root-only file; the old one stops at once
       fabricctl client remove <name>             the client gone at once
       a role is one permission a client may hold (manual 4.3.1.NEW-api-clients)"""


def _row(c):
    """Purpose: one client as the command prints it.
    Inputs:  c — a row of list_clients.
    Returns: str, several lines.
    Fails:   never.
    Feeds:   run_client_command (list, show)."""
    return (f"{c['name']}\n  state:  {c['state']}\n  roles:  {', '.join(c['roles']) or '(none)'}\n"
            f"  groups: {', '.join(c['groups']) or '(none: no grant reaches it)'}"
            + (f"\n  about:  {c['description']}" if c["description"] else ""))


def run_client_command(argv, folder=FOLDER, container="samba"):
    """Purpose: `fabricctl client add | list | show | rotate | remove` — the products that call fabric's API (manual
             1.3.3.3.1, 4.3.3.1): only routes to this folder's units and prints.
    Inputs:  argv — list of str after "client". add: name, --role R (repeatable), --description T; show, rotate,
             remove: name; folder — where a secret's file is written, container — the DC's (tests pass their own).
    Returns: exit status: 0 done; 1 refused ("error: …" on stderr).
    Fails:   SystemExit 2 from argparse on bad arguments; SystemExit from the Keycloak admin client (Keycloak down,
             its admin sign-in refused); other exceptions propagate.
    Feeds:   fabriclib/cli.py (`fabricctl client`).
    Notes:   a secret is never printed and never an argument: add and rotate write it to a file root alone reads
             and say where. Adding, rotating and removing are audited (CLIENT_ADD, CLIENT_ROTATE, CLIENT_REMOVE)."""
    ap = argparse.ArgumentParser(prog="fabricctl client")
    sub = ap.add_subparsers(dest="cmd", required=True)
    add = sub.add_parser("add", help="make a product's client")
    add.add_argument("name")
    add.add_argument("--role", action="append", default=[], help="a permission the client holds (repeatable)")
    add.add_argument("--description", default="", help="what the client is")
    sub.add_parser("list", help="the clients")
    for command in ("show", "rotate", "remove"):
        sub.add_parser(command).add_argument("name")
    ap.usage = USAGE.removeprefix("usage: ")    # after the subparsers: they take their prog from it
    args = ap.parse_args(argv)
    v = load_vars()
    if not v.get("install_keycloak"):
        print("error: a client needs Keycloak (install_keycloak: true)", file=sys.stderr)
        return 1
    kc, realm = keycloak_admin(v, load_secrets(v=v))
    actor = getpass.getuser()
    try:
        if args.cmd == "add":
            made = add_client(kc, realm, v, args.name, args.role, args.description, container)
            write_audit(actor, "CLIENT_ADD", f"client={made['name']} roles={','.join(made['roles'])}", "cli")
            path = write_client_secret(made["name"], made["secret"], folder)
            print(f"client {made['name']} made\n  client id: {made['client_id']}\n  secret:    in {path} (root only: "
                  f"carry it to the product, then delete it here)\n  token:     {made['token_url']}\n"
                  f"  roles:     {', '.join(made['roles']) or '(none)'}\n"
                  f"  next:      put {made['client_id']} in a group and name the group in a grant (manual "
                  "4.3.1.NEW-api-clients)")
            if not made["roles"]:
                print(f"  it holds no role yet: a client may hold {', '.join(client_permissions())}")
        elif args.cmd in ("list", "show"):
            rows = list_clients(kc, realm, v, container)
            if args.cmd == "show":
                rows = [c for c in rows if c["name"] == args.name]
                if not rows:
                    raise ValidationError(f"no client {args.name} (fabricctl client list)")
            print("\n".join(_row(c) for c in rows) if rows else "no clients (fabricctl client add <name> --role …)")
        elif args.cmd == "rotate":
            secret = rotate_client(kc, realm, args.name)
            write_audit(actor, "CLIENT_ROTATE", f"client={args.name}", "cli")
            print(f"client {args.name}: a new secret is in {write_client_secret(args.name, secret, folder)} (root "
                  "only); the old one gets no more tokens")
        else:
            gone = remove_client(kc, realm, v, args.name, container)
            write_audit(actor, "CLIENT_REMOVE", f"client={gone['name']}", "cli")
            print(f"client {gone['name']} removed: it gets no new token, and the one it holds is refused now")
    except ValidationError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0
