import os
import socket
import ssl

TIMEOUT = 10


def _answer(sock, host, path="/"):
    """Purpose: send one plain request on an open connection and read the status line nginx answers with.
    Inputs:  sock — a connected socket (TLS or not); host — the Host header; path — what is asked for.
    Returns: the status line, e.g. "HTTP/1.1 502 Bad Gateway".
    Fails:   OSError, ssl.SSLError, socket.timeout; ValueError when the answer is not HTTP.
    Feeds:   probe_apps."""
    sock.sendall(f"HEAD {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: fabric-probe\r\nConnection: close\r\n\r\n"
                 .encode())
    first = sock.recv(256).split(b"\r\n", 1)[0].decode("latin-1")
    if not first.startswith("HTTP/"):
        raise ValueError(f"not an HTTP answer: {first[:60]!r}")
    return first


def probe_apps(v, base, names, connect=socket.create_connection):
    """Purpose: after a reload, whether nginx serves fabric's own names and each changed app (manual 1.8.10.10 step 5,
             1.8.10.17): /health over port 80, and a TLS request at each app's name verified against fabric's root.
             Any HTTP answer passes: a 502 is an app that is down, not a configuration that failed.
    Inputs:  v — the settings (ip_nginx, domain); base — the deploy base (the root at stepca/data/certs/root_ca.crt);
             names — the apps' names to probe; connect — socket.create_connection (tests).
    Returns: {"fabric": "" or why /health failed, "apps": {name: "" or why it failed}, "codes": {name: the HTTP status
             each app's name answered with (502 or 504: nginx serves it, the app does not answer)}}.
    Fails:   never.
    Feeds:   proxy/apply_apps.
    Notes:   reaches nginx at its address on fabric_net (ip_nginx), which fabric-agent may reach (its unit allows
             localhost and fabric_subnet only)."""
    ip = str(v.get("ip_nginx") or "10.255.0.10")
    out = {"fabric": "", "apps": {}, "codes": {}}
    try:
        with connect((ip, 80), timeout=TIMEOUT) as s:
            line = _answer(s, "localhost", "/health")
        if " 200" not in line:
            out["fabric"] = f"/health answered {line}"
    except (OSError, ValueError) as e:
        out["fabric"] = f"nginx did not answer on port 80: {e}"
    try:
        ctx = ssl.create_default_context(cafile=os.path.join(base, "stepca", "data", "certs", "root_ca.crt"))
    except (OSError, ssl.SSLError) as e:
        return {**out, "apps": {name: f"fabric's root could not be read: {e}" for name in names}}
    domain = str(v.get("domain") or "")
    for name in names:
        fqdn = f"{name}.{domain}"
        try:
            with connect((ip, 443), timeout=TIMEOUT) as raw, ctx.wrap_socket(raw, server_hostname=fqdn) as s:
                line = _answer(s, fqdn)
            out["apps"][name] = ""
            out["codes"][name] = int(line.split()[1]) if len(line.split()) > 1 and line.split()[1].isdigit() else 0
        except (OSError, ValueError, ssl.SSLError) as e:
            out["apps"][name] = f"{fqdn} was not served with its certificate: {e}"
    return out
