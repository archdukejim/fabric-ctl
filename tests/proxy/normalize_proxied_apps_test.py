#!/usr/bin/env python3
"""The setting proxied_apps (proxy/normalize_proxied_apps, with app_name_refused and upstream_refused; manual 1.8.10.5,
1.2.13): defaults filled, each refusal naming the app and why.

    python3 tests/proxy/normalize_proxied_apps_test.py
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))
from fabriclib.common.errors import ValidationError  # noqa: E402
from fabriclib.proxy.normalize_proxied_apps import normalize_proxied_apps  # noqa: E402

FAILED = 0


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {detail}"))


V = {"domain": "lab.example", "hostname": "core", "host_ip": "192.168.7.53", "fabric_subnet": "10.255.0.0/24",
     "ip_nginx_apps": "10.255.1.10", "hostname_landing": "info.lab.example", "hostname_mgr": "fabric.lab.example",
     "hostname_keycloak": "sso.lab.example", "hostname_nginx": "nginx.lab.example", "install_webui": True,
     "install_keycloak": True}


def refused(apps, served=()):
    try:
        normalize_proxied_apps({**V, "proxied_apps": apps}, served)
    except ValidationError as e:
        return str(e)
    return ""


# covers: setting:proxied_apps +
out = normalize_proxied_apps({**V, "proxied_apps": [{"name": "Grafana", "upstream": {"host": "grafana", "port": "3000"}}]})
check("positive: one app gets the design's defaults (1.8.10.5)", out == [{
    "name": "grafana", "upstream": {"host": "grafana", "port": 3000, "scheme": "http"}, "sign_in": True,
    "sign_in_groups": ["Domain Users"], "websockets": True, "max_body": "16m", "rate": {"per_second": 10, "burst": 50},
    "custom": "", "enabled": True}], out)
out = normalize_proxied_apps({**V, "proxied_apps": [
    {"name": "wiki", "upstream": {"host": "192.168.7.20", "port": 443, "scheme": "HTTPS"}, "sign_in": "off",
     "websockets": False, "max_body": "512K", "rate": {"per_second": 5, "burst": 10}, "enabled": "no"},
    {"name": "git", "upstream": {"host": "gitea.other_apps", "port": 3000}, "sign_in_groups": "Dev team, Ops"}]})
check("positive: every setting given is kept, words for on and off read",
      out[0]["upstream"]["scheme"] == "https" and out[0]["sign_in"] is False and out[0]["max_body"] == "512k"
      and out[0]["enabled"] is False and out[0]["rate"] == {"per_second": 5, "burst": 10}
      and out[1]["sign_in_groups"] == ["Dev team", "Ops"], out)
check("positive: none set is an empty list", normalize_proxied_apps(V) == [])
out = normalize_proxied_apps({**V, "proxied_apps": [
    {"name": "a", "upstream": {"host": "a", "port": 1}, "sign_in": False, "sign_in_groups": ["Domain Users"]},
    {"name": "b", "upstream": {"host": "b", "port": 1}, "sign_in_groups": []}]})
check("positive: the default group alone is dropped when sign-in is off; none set with sign-in is Domain Users",
      out[0]["sign_in_groups"] == [] and out[1]["sign_in_groups"] == ["Domain Users"], out)

# covers: setting:proxied_apps -
for apps, want in [
    ([{"name": "core", "upstream": {"host": "a", "port": 1}}], "this host's own name"),
    ([{"name": "sso", "upstream": {"host": "a", "port": 1}}], "fabric's name for"),
    ([{"name": "fabric", "upstream": {"host": "a", "port": 1}}], "the web console"),
    ([{"name": "info", "upstream": {"host": "a", "port": 1}}], "hostname_landing"),
    ([{"name": "a", "upstream": {"host": "x", "port": 1}}, {"name": "A", "upstream": {"host": "y", "port": 2}}],
     "another app's"),
    ([{"name": "my_app", "upstream": {"host": "a", "port": 1}}], "not a name in the site's zone"),
    ([{"name": "x", "upstream": {"host": "keycloak", "port": 8443}}], "fabric's own containers"),
    ([{"name": "x", "upstream": {"host": "openbao.fabric_net", "port": 8200}}], "fabric's own containers"),
    ([{"name": "x", "upstream": {"host": "10.255.0.90", "port": 8200}}], "fabric's own network"),
    ([{"name": "x", "upstream": {"host": "192.168.7.53", "port": 80}}], "this host's own address"),
    ([{"name": "x", "upstream": {"host": "127.0.0.1", "port": 80}}], "not an address"),
    ([{"name": "x", "upstream": {"host": "core.lab.example", "port": 80}}], "this host's"),
    ([{"name": "x", "upstream": {"host": "a b", "port": 80}}], "not a container name"),
    ([{"name": "x", "upstream": {"host": "a", "port": 70000}}], "upstream port"),
    ([{"name": "x", "upstream": {"host": "a"}}], "a host and a port"),
    ([{"name": "x", "upstream": {"host": "a", "port": 1, "scheme": "ftp"}}], "http or https"),
    ([{"name": "x", "upstream": {"host": "a", "port": 1}, "max_body": "lots"}], "max_body"),
    ([{"name": "x", "upstream": {"host": "a", "port": 1}, "rate": {"per_second": 0}}], "rate per second"),
    ([{"name": "x", "upstream": {"host": "a", "port": 1}, "sign_in_groups": ["a;b"]}], "not group names"),
    ([{"name": "x", "upstream": {"host": "a", "port": 1}, "sign_in": False, "sign_in_groups": ["ops"]}],
     "need sign-in"),
    ([{"name": "x", "upstream": {"host": "a", "port": 1}, "websockets": "maybe"}], "on or off"),
    ([{"name": "x", "upstream": {"host": "a", "port": 1}, "colour": "red"}], "unknown settings colour"),
    ([{"name": "x", "upstream": {"host": "a", "port": 1}, "custom": "include /etc/passwd;"}], "never accepted"),
    (["grafana"], "number 1"),
]:
    err = refused(apps)
    check(f"negative: refused, naming the app: {want}", want in err and "proxied app" in err, err)
err = refused([{"name": "x", "upstream": {"host": "192.168.20.1", "port": 80}}], served=["192.168.20.1"])
check("negative: an address fabric's pages are served on is the host's", "this host's own address" in err, err)
try:
    normalize_proxied_apps({**V, "proxied_apps": {"name": "x"}})
    err = ""
except ValidationError as e:
    err = str(e)
check("negative: proxied_apps not a list", "must be a list" in err, err)
NOKC = {**V, "install_keycloak": False}
check("positive: an app that signs in on an install without Keycloak is kept (served a placeholder, 1.8.10.9)",
      normalize_proxied_apps({**NOKC, "proxied_apps": [{"name": "x", "upstream": {"host": "x", "port": 80}}]})[0]["sign_in"]
      is True)
check("...one without sign-in, or disabled, is fine there", len(normalize_proxied_apps({**NOKC, "proxied_apps": [
    {"name": "x", "upstream": {"host": "x", "port": 80}, "sign_in": False},
    {"name": "y", "upstream": {"host": "y", "port": 80}, "enabled": False}]})) == 2)
print(f"\n{'all passed' if not FAILED else f'{FAILED} failed'}")
sys.exit(1 if FAILED else 0)
