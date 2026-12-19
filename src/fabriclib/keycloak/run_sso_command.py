import argparse
import getpass
import json
import sys

from fabriclib.common.errors import ValidationError
from fabriclib.common.load_vars import load_vars
from fabriclib.common.write_audit import write_audit
from fabriclib.keycloak.add_app_client import add_app_client
from fabriclib.keycloak.app_client_id import PREFIX
from fabriclib.keycloak.keycloak_admin import keycloak_admin
from fabriclib.keycloak.list_app_clients import list_app_clients
from fabriclib.keycloak.remove_app_client import remove_app_client
from fabriclib.secrets.load_secrets import load_secrets

USAGE = """usage: fabricctl sso add <name> --redirect URL (repeatable) [--json]
                                                  register an app; prints its client id and secret once
       fabricctl sso list [--json]                the registered apps
       fabricctl sso remove <name> [--json]       unregister an app
       --json: one JSON document on stdout, for a program (manual 4.6.2.6)"""
GROUPS_CLAIM = "groups"             # the claim add_app_client's mapper writes


def _json(value):
    """Purpose: a command's answer for a program: one JSON document on stdout, nothing else there (manual 1.6.2.7).
    Inputs:  value — dict or list of str values.
    Returns: None; prints it.
    Fails:   OSError if stdout is closed.
    Feeds:   run_sso_command (--json)."""
    print(json.dumps(value, indent=2))


def run_sso_command(argv):
    """Purpose: `fabricctl sso add | list | remove` — apps (Proxmox VE, TrueNAS, …) signing people in through this
             site's Keycloak (manual 4.6.2): only routes to the keycloak/ units and prints, as text or, with --json,
             as JSON (1.6.2.7, decision 2.1.6.122).
    Inputs:  argv — list of str after "sso". add: name, --redirect URL (repeatable); each: --json.
    Returns: exit status: 0 done; 1 refused ("error: …" on stderr, stdout empty).
    Fails:   SystemExit 2 from argparse on bad arguments; SystemExit from the Keycloak admin client (Keycloak down,
             its admin sign-in refused); other exceptions propagate.
    Feeds:   fabriclib/cli.py (`fabricctl sso`).
    Notes:   the client secret is printed once and kept nowhere by fabric; adding and removing are audited
             (SSO_APP_ADD, SSO_APP_REMOVE). The JSON keys are an interface: one may be added, none renamed or
             removed."""
    ap = argparse.ArgumentParser(prog="fabricctl sso")
    sub = ap.add_subparsers(dest="cmd", required=True)
    add = sub.add_parser("add", help="register an app; prints its client id and secret once")
    add.add_argument("name")
    add.add_argument("--redirect", action="append", default=[], help="the app's redirect URL (repeatable)")
    lst = sub.add_parser("list", help="the registered apps")
    rem = sub.add_parser("remove", help="unregister an app")
    rem.add_argument("name")
    for command in (add, lst, rem):
        command.add_argument("--json", action="store_true", help="answer in JSON, for a program")
    ap.usage = USAGE.removeprefix("usage: ")    # after the subparsers: they take their prog from it
    args = ap.parse_args(argv)
    v = load_vars()
    if not v.get("install_keycloak"):
        print("error: single sign-on needs Keycloak (install_keycloak: true)", file=sys.stderr)
        return 1
    kc, realm = keycloak_admin(v, load_secrets(v=v))
    actor = getpass.getuser()
    try:
        if args.cmd == "add":
            app = add_app_client(kc, realm, v, args.name, args.redirect)
            write_audit(actor, "SSO_APP_ADD", f"app={app['client_id']} redirects={','.join(args.redirect)}", "cli")
            if args.json:
                _json({"name": app["client_id"].removeprefix(PREFIX), "client_id": app["client_id"],
                       "client_secret": app["secret"], "issuer": app["issuer"], "discovery": app["discovery"],
                       "groups_claim": GROUPS_CLAIM})
                return 0
            print(f"client id:     {app['client_id']}\nclient secret: {app['secret']}   (shown once: copy it now)\n"
                  f"issuer:        {app['issuer']}\ndiscovery:     {app['discovery']}\n"
                  "groups claim:  groups (the person's domain groups, to map to the app's roles)")
        elif args.cmd == "list":
            apps = list_app_clients(kc, realm)
            if args.json:
                _json([{"name": a["name"], "client_id": a["client_id"], "redirects": a["redirects"]} for a in apps])
                return 0
            for a in apps:
                print(f"{a['name']:<20} {a['client_id']:<24} {' '.join(a['redirects'])}")
            if not apps:
                print("no apps registered (fabricctl sso add <name> --redirect https://…)")
        else:
            gone = remove_app_client(kc, realm, args.name)
            write_audit(actor, "SSO_APP_REMOVE", f"app={gone}", "cli")
            if args.json:
                _json({"name": gone.removeprefix(PREFIX), "client_id": gone})
                return 0
            print(f"{gone} removed: the app can no longer sign people in")
    except ValidationError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0
