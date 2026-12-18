import argparse
import getpass
import sys

from fabriclib.common.errors import ValidationError
from fabriclib.common.load_vars import load_vars
from fabriclib.common.paths import DEPLOY_BASE_DIR
from fabriclib.proxy.app_states import app_states
from fabriclib.proxy.apply_apps import apply_apps
from fabriclib.proxy.prestart_apps import prestart_apps
from fabriclib.proxy.remove_app import remove_app
from fabriclib.proxy.save_app import save_app

USAGE = """usage: fabricctl apps list                         the proxied apps and their state (up, down, failed, ...)
       fabricctl apps add <name> --upstream HOST:PORT [options]
                                                  add an app (then `fabricctl apps apply`)
       fabricctl apps set <name> [options]        change an app's settings (then apply)
       fabricctl apps enable <name>               serve it again, and apply
       fabricctl apps disable <name>              serve nothing at its name, keeping its settings, and apply
       fabricctl apps remove <name>               remove an app (then apply)
       fabricctl apps apply                       put the settings in front of nginx, checked, with its fallback
       fabricctl apps prestart                    choose the apps' files nginx starts with (nginx's own unit runs it)
options: --rename NAME, --upstream HOST:PORT, --https | --http, --sign-in | --no-sign-in, --groups "A,B",
         --websockets | --no-websockets, --max-body SIZE, --rate N, --burst N, --custom-file FILE (or - for stdin)"""


def _options(p):
    """Purpose: the per-app options `add` and `set` share (manual 1.8.10.5).
    Inputs:  p — an argparse parser.
    Returns: None.
    Fails:   never.
    Feeds:   run_apps_command."""
    p.add_argument("--upstream", help="HOST:PORT: a container on other_apps, or an address or name on the LAN")
    p.add_argument("--https", dest="scheme", action="store_const", const="https", help="the upstream speaks HTTPS")
    p.add_argument("--http", dest="scheme", action="store_const", const="http")
    p.add_argument("--sign-in", dest="sign_in", action="store_true", default=None)
    p.add_argument("--no-sign-in", dest="sign_in", action="store_false")
    p.add_argument("--groups", help="directory groups allowed in, comma-separated (default: Domain Users, every "
                                    "person in the directory)")
    p.add_argument("--websockets", dest="websockets", action="store_true", default=None)
    p.add_argument("--no-websockets", dest="websockets", action="store_false")
    p.add_argument("--max-body")
    p.add_argument("--rate", type=int)
    p.add_argument("--burst", type=int)
    p.add_argument("--custom-file", help="the app's custom nginx section (1.8.10.7), from a file or - for stdin")


def _merged(app, args):
    """Purpose: an app's settings with the options given on the command line applied.
    Inputs:  app — the stored entry ({} for a new one); args — the parsed options.
    Returns: the entry to save.
    Fails:   ValidationError: --upstream not HOST:PORT; OSError reading --custom-file.
    Feeds:   run_apps_command."""
    out = {k: (dict(v) if isinstance(v, dict) else v) for k, v in app.items()}
    if args.upstream:
        host, sep, port = args.upstream.rpartition(":")
        if not sep or not host:
            raise ValidationError(f"--upstream is HOST:PORT (got {args.upstream!r})")
        out["upstream"] = {**out.get("upstream", {}), "host": host, "port": port}
    if args.scheme:
        out.setdefault("upstream", {})["scheme"] = args.scheme
    for key in ("sign_in", "websockets"):
        if getattr(args, key) is not None:
            out[key] = getattr(args, key)
    if args.groups is not None:
        out["sign_in_groups"] = [g for g in args.groups.split(",") if g.strip()]
    if args.max_body:
        out["max_body"] = args.max_body
    if args.rate is not None or args.burst is not None:
        rate = dict(out.get("rate") or {"per_second": 10, "burst": 50})
        rate.update({k: v for k, v in (("per_second", args.rate), ("burst", args.burst)) if v is not None})
        out["rate"] = rate
    if args.custom_file:
        out["custom"] = sys.stdin.read() if args.custom_file == "-" else open(args.custom_file).read()
    return out


def run_apps_command(argv):
    """Purpose: `fabricctl apps …` — the proxied apps from the host (manual 1.8.10.11, 4.8.10): `fabricctl` never
             depends on nginx, so an app can be turned off when the console cannot be reached. Routes to the proxy/
             units and prints.
    Inputs:  argv — list of str after "apps" (USAGE).
    Returns: exit status: 0 done; 1 refused or failed ("error: …" on stderr); prestart always 0 (nginx's start never
             fails for the apps).
    Fails:   SystemExit 2 from argparse on bad arguments; OSError from the settings file.
    Feeds:   fabriclib/cli.py (`fabricctl apps`); nginx's unit (ExecStartPre `fabricctl apps prestart`).
    Notes:   run as root: the custom section's Domain Admins check (1.8.10.12) is the console's; root on the host is
             past it, as for backups. Changes are audited by save_app, remove_app and apply_apps."""
    ap = argparse.ArgumentParser(prog="fabricctl apps")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="the proxied apps and their state")
    add = sub.add_parser("add", help="add an app")
    add.add_argument("name")
    _options(add)
    st = sub.add_parser("set", help="change an app")
    st.add_argument("name")
    st.add_argument("--rename")
    _options(st)
    for c in ("enable", "disable", "remove"):
        sub.add_parser(c).add_argument("name")
    sub.add_parser("apply", help="put the settings in front of nginx")
    sub.add_parser("prestart", help="choose the files nginx starts with")
    ap.usage = USAGE.removeprefix("usage: ")
    args = ap.parse_args(argv)
    if args.cmd == "prestart":
        try:
            print(f"nginx starts with {prestart_apps(load_vars(), DEPLOY_BASE_DIR)} (manual 1.8.10.11)")
        except Exception as e:                  # never fail nginx's start for the apps' sake
            print(f"the apps' files could not be chosen: {e}")
        return 0
    actor = getpass.getuser()
    try:
        v = load_vars()
        by_name = {str(a.get("name") or "").lower(): a for a in v.get("proxied_apps") or [] if isinstance(a, dict)}
        if args.cmd == "list":
            rows = app_states(v, DEPLOY_BASE_DIR, live=True)
            for r in rows:
                print(f"{r['fqdn']:<32} {r['state']:<12} {r['upstream']:<36} "
                      f"{'sign-in' if r['sign_in'] else 'open':<8} {r['why']}")
            if not rows:
                print("no proxied apps (fabricctl apps add <name> --upstream HOST:PORT)")
        elif args.cmd == "add":
            if not args.upstream:
                raise ValidationError("an app needs --upstream HOST:PORT")
            app = save_app(actor, _merged({"name": args.name}, args))
            print(f"{app['name']} added: run `fabricctl apps apply` to serve it")
        elif args.cmd == "set":
            old = by_name.get(args.name.lower())
            if old is None:
                raise ValidationError(f"no proxied app named {args.name}")
            app = _merged(old, args)
            if args.rename:
                app["name"] = args.rename
            app = save_app(actor, app, old_name=args.name)
            print(f"{app['name']} changed: run `fabricctl apps apply` to serve it")
        elif args.cmd in ("enable", "disable"):
            old = by_name.get(args.name.lower())
            if old is None:
                raise ValidationError(f"no proxied app named {args.name}")
            save_app(actor, {**old, "enabled": args.cmd == "enable"}, old_name=args.name)
            res = apply_apps(actor, "cli")
            print(f"{args.name} {args.cmd}d; serving: {', '.join(res['apps']) or 'no app'}")
        elif args.cmd == "remove":
            remove_app(actor, args.name)
            print(f"{args.name} removed: run `fabricctl apps apply` to take it off nginx and revoke its certificate")
        else:
            res = apply_apps(actor, "cli")
            print(f"applied; serving: {', '.join(res['apps']) or 'no app'}; "
                  f"changed: {', '.join(res['changed']) or '-'}")
            for name, why in sorted(res["cert_errors"].items()):
                print(f"warning: {name}'s certificate: {why}", file=sys.stderr)
    except ValidationError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0
