#!/usr/bin/env python3
"""`fabricctl apps` (proxy/run_apps_command, save_app, remove_app, app_states; manual 4.8.10.3): each subcommand done and
refused. The settings file is a dict here and the Apply a recorded stand-in (tests/proxy/nginx_apps_check.py and the
sandbox run the real one); save_app and remove_app run for real on that dict.

    python3 tests/proxy/run_apps_command_test.py
"""
import contextlib
import io
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))
from fabriclib.common.errors import NotFound, ValidationError  # noqa: E402
import fabriclib.proxy.run_apps_command as cmd  # noqa: E402
from fabriclib.proxy.remove_app import remove_app  # noqa: E402
from fabriclib.proxy.save_app import save_app  # noqa: E402

FAILED = 0


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {detail}"))


DATA = {"domain": "lab.example", "hostname": "core", "host_ip": "192.168.7.53", "proxied_apps": [],
        "dns": {"dynamic_zone_var": {"CNAME": [{"name": "nas-ui", "canonical": "nas"}, {"name": "ca", "canonical": "core"}]}},
        "dns_fabric_own": {"CNAME": [{"name": "ca", "canonical": "core"}]}}
AUDIT, APPLIED = [], []
base = tempfile.mkdtemp()


@contextlib.contextmanager
def nolock():
    yield


def load():
    return DATA


def save(data):
    DATA.update(data)


cmd.load_vars = load
cmd.save_app = lambda actor, app, old_name=None, source="cli": save_app(actor, app, old_name, source, (load, save), nolock)
cmd.remove_app = lambda actor, name, source="cli": remove_app(actor, name, source, (load, save), nolock)
import fabriclib.proxy.save_app as _s  # noqa: E402
import fabriclib.proxy.remove_app as _r  # noqa: E402
_s.write_audit = _r.write_audit = lambda *a: AUDIT.append(a[1:3])
cmd.DEPLOY_BASE_DIR = base


def fake_apply(actor, source):
    APPLIED.append(source)
    return {"apps": [a["name"] for a in DATA["proxied_apps"] if a["enabled"]], "changed": [], "cert_errors": {}}


cmd.apply_apps = fake_apply
cmd.app_states = lambda v, b, live=False: [{"fqdn": f"{a['name']}.lab.example", "state": "up", "why": "",
                                            "upstream": "http://x:1", "sign_in": True} for a in v["proxied_apps"]]


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = cmd.run_apps_command(list(argv))
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


try:
    # covers: cli:apps +
    # covers: cli:apps.list -
    rc, out, _ = run("list")
    check("positive: list with no app says how to add one", rc == 0 and "fabricctl apps add" in out, out)
    # covers: cli:apps.add +
    rc, out, _ = run("add", "Grafana", "--upstream", "grafana:3000", "--groups", "Ops team,Dev", "--max-body", "64m")
    check("positive: add stores the app normalized and audited, and says to apply",
          rc == 0 and DATA["proxied_apps"][0]["name"] == "grafana" and DATA["proxied_apps"][0]["sign_in_groups"]
          == ["Ops team", "Dev"] and ("PROXY_APP_ADD", AUDIT[-1][1]) == AUDIT[-1] and "apps apply" in out, (out, DATA))
    # covers: cli:apps.list +
    rc, out, _ = run("list")
    check("positive: list shows each app and its state", rc == 0 and "grafana.lab.example" in out and "up" in out, out)
    # covers: cli:apps.add -
    for args, want in [(("add", "grafana", "--upstream", "g:1"), "another app's"),
                       (("add", "ca", "--upstream", "g:1"), "fabric's name"),
                       (("add", "nas-ui", "--upstream", "g:1"), "your own CNAME record nas-ui"),
                       (("add", "x"), "--upstream"), (("add", "x", "--upstream", "nocolon"), "HOST:PORT"),
                       (("add", "x", "--upstream", "keycloak:8443"), "fabric's own containers")]:
        before = list(DATA["proxied_apps"])
        rc, _, err = run(*args)
        check(f"negative: add refused, nothing stored: {want}", rc == 1 and want in err
              and DATA["proxied_apps"] == before, err)
    rc, _, err = run("add")
    check("negative: add without a name: usage", rc == 2)
    # covers: cli:apps.set +
    cf = os.path.join(base, "custom.conf")
    with open(cf, "w") as f:
        f.write("location /api/ { proxy_read_timeout 60s; }\n")
    rc, out, _ = run("set", "grafana", "--no-websockets", "--rate", "5", "--custom-file", cf)
    g = DATA["proxied_apps"][0]
    check("positive: set changes only what is given; the custom section's change is audited",
          rc == 0 and g["websockets"] is False and g["rate"] == {"per_second": 5, "burst": 50}
          and g["max_body"] == "64m" and "custom=changed" in AUDIT[-1][1], (g, AUDIT[-1]))
    rc, out, _ = run("set", "grafana", "--rename", "dash")
    check("positive: set --rename renames it", rc == 0 and DATA["proxied_apps"][0]["name"] == "dash"
          and "was=grafana" in AUDIT[-1][1], AUDIT[-1])
    # covers: cli:apps.set -
    with open(cf, "w") as f:
        f.write("include /etc/passwd;\n")
    rc, _, err = run("set", "dash", "--custom-file", cf)
    check("negative: set refuses a custom section with a directive never accepted, naming it",
          rc == 1 and "`include` is never accepted" in err and DATA["proxied_apps"][0]["custom"].startswith("location"),
          err)
    rc, _, err = run("set", "nosuch", "--rate", "1")
    check("negative: set names an app that does not exist", rc == 1 and "no proxied app named nosuch" in err, err)
    # covers: cli:apps.enable cli:apps.disable +
    rc, out, _ = run("disable", "dash")
    check("positive: disable keeps the settings, turns it off and applies", rc == 0
          and DATA["proxied_apps"][0]["enabled"] is False and APPLIED == ["cli"] and "serving: no app" in out, out)
    rc, out, _ = run("enable", "dash")
    check("positive: enable turns it back on and applies", rc == 0 and DATA["proxied_apps"][0]["enabled"] is True
          and len(APPLIED) == 2 and "serving: dash" in out, out)
    # covers: cli:apps.enable cli:apps.disable -
    rc, _, err = run("disable", "nosuch")
    check("negative: disable names an app that does not exist, nothing applied", rc == 1 and len(APPLIED) == 2, err)
    # covers: cli:apps.apply +
    rc, out, _ = run("apply")
    check("positive: apply reports what is served", rc == 0 and "serving: dash" in out, out)

    # covers: cli:apps.apply -
    def refuse(actor, source):
        raise ValidationError("nginx refused the apps' configuration: … wiki.conf:3; nothing was changed")
    cmd.apply_apps = refuse
    rc, _, err = run("apply")
    check("negative: an Apply nginx refuses: exit 1, nginx's reason", rc == 1 and "wiki.conf:3" in err, err)
    # covers: cli:apps.remove +
    rc, out, _ = run("remove", "dash")
    check("positive: remove takes it out, audited, and says what Apply does", rc == 0 and DATA["proxied_apps"] == []
          and AUDIT[-1] == ("PROXY_APP_REMOVE", "app=dash") and "revoke" in out, out)
    # covers: cli:apps.remove -
    try:
        remove_app("a", "dash", "cli", (load, save), nolock)
        err = ""
    except NotFound as e:
        err = str(e)
    rc, _, err2 = run("remove", "dash")
    check("negative: remove of an app that is not there", "no proxied app named dash" in err and rc == 1, err2)

    # covers: cli:apps.prestart +
    cmd.prestart_apps = lambda v, b: "apps.good"
    rc, out, _ = run("prestart")
    check("positive: prestart says what nginx starts with", rc == 0 and "apps.good" in out, out)

    # covers: cli:apps.prestart -
    def boom(v, b):
        raise OSError("disk full")
    cmd.prestart_apps = boom
    rc, out, _ = run("prestart")
    check("negative: prestart never fails nginx's start: exit 0, the reason said", rc == 0 and "disk full" in out, out)
    # covers: cli:apps -
    rc, _, _ = run("frobnicate")
    check("negative: an unknown subcommand: usage, exit 2", rc == 2)
finally:
    shutil.rmtree(base)
print(f"\n{'all passed' if not FAILED else f'{FAILED} failed'}")
sys.exit(1 if FAILED else 0)
