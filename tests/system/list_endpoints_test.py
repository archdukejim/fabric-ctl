#!/usr/bin/env python3
"""Where a site's services are, for a product (system/list_endpoints, run_endpoints_command; manual
1.3.3.NEW-endpoints-call): every field from the settings and a real root certificate, a service the site does not
offer given as null, no secret in the answer, and `fabricctl endpoints` printing the same. The route through a real
fabric-agent: tests/pki/run.py; its refusal without the permission: tests/webui/test_container.py.

    python3 tests/system/list_endpoints_test.py      (needs openssl)
"""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))
from fabriclib.system.list_endpoints import list_endpoints  # noqa: E402
from fabriclib.system.run_endpoints_command import run_endpoints_command  # noqa: E402

FAILED = 0
SECRETS = ("kc-admin-Passw0rd", "tsig-c2VjcmV0", "ldap-bind-Passw0rd")


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {str(detail)[:400]}"))


def printed(v, args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = run_endpoints_command(v, args)
    return code, out.getvalue()


with tempfile.TemporaryDirectory() as base:
    certs = os.path.join(base, "stepca", "data", "certs")
    os.makedirs(certs)
    root = os.path.join(certs, "root_ca.crt")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-keyout", os.path.join(base, "root.key"), "-out", root, "-days", "2", "-subj",
                    "/CN=fabric test root"], check=True, capture_output=True)
    sha = subprocess.run(["openssl", "x509", "-in", root, "-noout", "-fingerprint", "-sha256"], check=True,
                         capture_output=True, text=True).stdout.strip().split("=", 1)[1]
    V = {"deploy_base_dir": base, "domain": "lan.test", "site_name": "home", "host_ip": "192.168.7.53",
         "hostname_keycloak": "sso.lan.test", "hostname_stepca": "ca.lan.test", "cert_service_days": 47,
         "dns_filter": "bind", "bind_dns_port": 5053, "hostname_dc": "dc1.ad.lan.test",
         "ad_base_dn": "DC=ad,DC=lan,DC=test", "ad_realm": "AD.LAN.TEST", "ntp_serve": True,
         # what must never be answered
         "keycloak_admin_password": SECRETS[0], "tsig_keys": {"acme-nas": {"secret": SECRETS[1]}},
         "ldap_bind_password": SECRETS[2]}

    out = list_endpoints(V)
    check("the site and its domain", out["fabric"]["site"] == "home" and out["fabric"]["domain"] == "lan.test"
          and out["fabric"]["version"], out["fabric"])
    check("OIDC: the issuer is the realm named for the domain, and its discovery document",
          out["oidc"] == {"issuer": "https://sso.lan.test/realms/lan.test",
                          "discovery": "https://sso.lan.test/realms/lan.test/.well-known/openid-configuration"},
          out["oidc"])
    check("OIDC: an install that named its realm gives that realm",
          list_endpoints({**V, "webui_realm": "house"})["oidc"]["issuer"] == "https://sso.lan.test/realms/house")
    check("ACME: the directory, the names it signs and their lifetime",
          out["acme"] == {"directory": "https://ca.lan.test/acme/acme/directory", "names": "<name>.lan.test",
                          "days": 47}, out["acme"])
    check("the root CA: its PEM, the fingerprint openssl gives for the file, and where its files are",
          out["ca"]["root_pem"].startswith("-----BEGIN CERTIFICATE-----") and out["ca"]["root_sha256"] == sha
          and out["ca"]["url"] == "http://ca.lan.test/certs/", out["ca"])
    check("DNS: the host on 53 where the DNS filter's resolver answers clients (BIND itself is on 5053)",
          out["dns"] == {"servers": [{"address": "192.168.7.53", "port": 53}], "domain": "lan.test"}, out["dns"])
    check("DNS: BIND's own port where the filter is off",
          list_endpoints({**V, "dns_filter": "none", "bind_dns_port": 5353})["dns"]["servers"]
          == [{"address": "192.168.7.53", "port": 5353}])
    check("LDAP: the DC over LDAPS, the base DN and the realm",
          out["ldap"] == {"url": "ldaps://dc1.ad.lan.test:636", "base_dn": "DC=ad,DC=lan,DC=test",
                          "realm": "AD.LAN.TEST"}, out["ldap"])
    check("time: the host", out["ntp"] == {"servers": ["192.168.7.53"]}, out["ntp"])
    none = list_endpoints({**V, "hostname_dc": "", "ntp_serve": False})
    check("a service the site does not offer is null, not left out: no directory, chrony serving nothing",
          none["ldap"] is None and none["ntp"] is None and "ldap" in none and "ntp" in none, none)
    text = json.dumps(out)
    check("no secret of the settings is in the answer", not any(s in text for s in SECRETS), text)
    check("no field is named for a secret or an account",
          not any(w in text.lower() for w in ("password", "secret", "token", "private", "bind_dn", "user")), text)

    # refused: a setting or the root missing fails loudly, and nothing is answered in its place
    for label, bad, err in (("no Keycloak name", {k: x for k, x in V.items() if k != "hostname_keycloak"}, KeyError),
                            ("no root certificate", {**V, "deploy_base_dir": os.path.join(base, "gone")}, OSError)):
        try:
            got = list_endpoints(bad)
        except err as e:
            got = e
        check(f"refused: {label}: {err.__name__}, no partial answer", isinstance(got, err), got)

    code, shown = printed(V, [])
    # covers: cli:endpoints +
    check("fabricctl endpoints: each service on a line a person reads",
          code == 0 and "https://sso.lan.test/realms/lan.test" in shown and sha in shown
          and "192.168.7.53 port 53" in shown and "ldaps://dc1.ad.lan.test:636" in shown, shown)
    code, shown = printed({**V, "hostname_dc": "", "ntp_serve": False}, [])
    check("fabricctl endpoints: a service not offered says so",
          code == 0 and shown.count("not offered at this site") == 2, shown)
    code, shown = printed(V, ["--json"])
    check("fabricctl endpoints --json: the route's answer", code == 0 and json.loads(shown) == out, shown)
    for args in (["--yaml"], ["--json", "extra"], ["list"]):
        code, shown = printed(V, args)
        # covers: cli:endpoints -
        check(f"refused: fabricctl endpoints {' '.join(args)}: exit 2 with the usage, nothing answered",
              code == 2 and "usage: fabricctl endpoints [--json]" in shown and "sso.lan.test" not in shown, shown)

print("\nall passed" if not FAILED else f"\n{FAILED} FAILED")
sys.exit(1 if FAILED else 0)
