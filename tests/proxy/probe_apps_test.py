#!/usr/bin/env python3
"""The probe after a reload (proxy/probe_apps; manual 1.8.10.10 step 5): /health over port 80, each app's name over TLS
verified against fabric's root. Real servers on this machine stand in for nginx: one HTTP, one TLS with a certificate
for the app's name from a throwaway root (openssl).

    python3 tests/proxy/probe_apps_test.py
"""
import http.server
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))
from fabriclib.proxy.probe_apps import probe_apps  # noqa: E402

FAILED = 0


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {detail}"))


class H(http.server.BaseHTTPRequestHandler):
    """As nginx's default server on port 80 answers: /health with the status, anything else sent to /info/ (302);
    an app's name over TLS with the status whatever is asked."""
    status = 200
    tls = False

    def do_HEAD(self):
        self.send_response(self.status if self.tls or self.path == "/health" else 302)
        self.end_headers()

    def log_message(self, *a):
        pass


def serve(ctx=None, status=200):
    handler = type("H2", (H,), {"status": status, "tls": bool(ctx)})
    srv = http.server.HTTPServer(("127.0.0.1", 0), handler)
    if ctx:
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def ossl(*args):
    subprocess.run(["openssl", *args], check=True, capture_output=True)


d = tempfile.mkdtemp()
try:
    root = os.path.join(d, "stepca", "data", "certs")
    os.makedirs(root)
    ossl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{d}/ca.key", "-out", f"{root}/root_ca.crt",
         "-days", "1", "-subj", "/CN=test root", "-addext", "basicConstraints=critical,CA:TRUE",
         "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    ossl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{d}/leaf.key", "-out", f"{d}/leaf.csr",
         "-subj", "/CN=grafana.lab.example")
    with open(f"{d}/ext", "w") as f:
        f.write("subjectAltName=DNS:grafana.lab.example\n")
    ossl("x509", "-req", "-in", f"{d}/leaf.csr", "-CA", f"{root}/root_ca.crt", "-CAkey", f"{d}/ca.key",
         "-CAcreateserial", "-out", f"{d}/leaf.crt", "-days", "1", "-extfile", f"{d}/ext")
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(f"{d}/leaf.crt", f"{d}/leaf.key")
    plain, secure, down = serve(), serve(tls, 502), serve(status=503)
    ports = {80: plain.server_address[1], 443: secure.server_address[1]}

    def connect(addr, timeout=None):
        return socket.create_connection(("127.0.0.1", ports[addr[1]]), timeout=timeout)

    v = {"ip_nginx": "10.255.0.10", "domain": "lab.example"}
    got = probe_apps(v, d, ["grafana"], connect)
    check("positive: /health answers and the app's name is served with its certificate (a 502 is a down app, not a "
          "failed configuration)", got == {"fabric": "", "apps": {"grafana": ""}, "codes": {"grafana": 502}}, got)
    got = probe_apps(v, d, ["wiki"], connect)
    check("negative: a name nginx does not serve with its own certificate fails, saying so",
          "wiki.lab.example was not served with its certificate" in got["apps"]["wiki"], got)
    ports[80] = down.server_address[1]
    got = probe_apps(v, d, [], connect)
    check("negative: /health not 200 fails fabric's own part", "503" in got["fabric"], got)
    ports[80] = 1
    got = probe_apps(v, d, [], connect)
    check("negative: nothing on port 80", "did not answer" in got["fabric"], got)
    got = probe_apps(v, os.path.join(d, "nowhere"), ["grafana"], connect)
    check("negative: no root to verify against: every app fails, never passes unverified",
          "root could not be read" in got["apps"]["grafana"], got)
finally:
    shutil.rmtree(d)
print(f"\n{'all passed' if not FAILED else f'{FAILED} failed'}")
sys.exit(1 if FAILED else 0)
