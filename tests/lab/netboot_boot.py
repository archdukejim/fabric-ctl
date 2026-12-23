#!/usr/bin/env python3
"""The netboot boot test's part on the build VM (manual 3.1.5, the netboot boot; design 1.10.4.49, point 4).

Kea from fabric's own image and templates, given a plan whose one subnet has a netboot preset, serves the test's
network; a stand-in boot server stands beside it (TFTP with Debian's iPXE binaries, a web server with one script).
Two machines with no system are then started by netboot_boot.sh. This waits for each to fetch its script, prints
what each asked for and was given, and removes everything it started.

    sudo python3 tests/lab/netboot_boot.py [--wait SECONDS]      (on g23-vm-dev-1; needs Docker, root)
"""
import argparse
import csv
import http.server
import os
import re
import shutil
import subprocess
import sys
import threading
import time

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[0:0] = [os.path.join(REPO, "src"), REPO, os.path.join(REPO, "tests", "common")]
from tests.common.kea_image import TAG as KEA_IMAGE, build_kea_image  # noqa: E402
from fabriclib.common.jinja_env import jinja_env  # noqa: E402
from fabriclib.common.read_images_lock import read_images_lock  # noqa: E402
from fabriclib.dhcp.normalize_dhcp import normalize_dhcp  # noqa: E402
from fabriclib.ipam.plan_to_dhcp import plan_to_dhcp  # noqa: E402

W = "/tmp/fabric-netboot-boot"                      # this test's only; removed at the end
NIC_MAC, ADDR, SUBNET = "02:88:00:05:00:03", "10.88.40.5", "10.88.40.0/24"
MACHINES = {"02:88:00:33:00:01": ("g23-vm-pxe-g1", "BIOS", "0", "undionly.kpxe"),
            "02:88:00:34:00:01": ("g23-vm-pxe-g2", "UEFI", "7", "ipxe.efi")}
KEA, TFTP, DUMP, HELPER = "fabric-netboot-kea", "fabric-netboot-tftp", "fabric-netboot-dump", "fabric/netboot-helper:test"
SCRIPT = b"#!ipxe\necho fabric netboot test: the script was fetched\nsleep 3\npoweroff\n"
FETCHED, FAILED = [], 0


def sh(cmd, ok=True, **kw):
    """Purpose: run one command. Inputs: cmd — list; ok — raise when it fails. Returns: CompletedProcess (text).
    Fails:   SystemExit with the command's output when ok and it failed. Feeds: this script."""
    res = subprocess.run(cmd, capture_output=True, text=True, **kw)
    if ok and res.returncode != 0:
        raise SystemExit(f"failed: {cmd}\n{res.stdout[-1500:]}{res.stderr[-1500:]}")
    return res


def check(name, cond, detail=""):
    """Purpose: print one check's result and count a failure. Inputs: name — str; cond — bool; detail — shown when
    it failed. Returns: nothing. Fails: never. Feeds: report."""
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {str(detail)[:400]}"))


def nic():
    """Purpose: the build VM's interface on the test's network, found by its MAC. Inputs: none. Returns: its name.
    Fails:   SystemExit when no interface has that MAC (scripts/lab/netboot_vms.ps1 has not run). Feeds: main."""
    for name in os.listdir("/sys/class/net"):
        try:
            if open(f"/sys/class/net/{name}/address").read().strip() == NIC_MAC:
                return name
        except OSError:
            continue
    raise SystemExit(f"no interface with MAC {NIC_MAC}: run scripts\\lab\\netboot_vms.ps1 on gaming-23 first")


def kea_config(iface):
    """Purpose: Kea's file as fabric renders it from a plan with one netboot preset. Inputs: iface — the interface
    Kea serves. Returns: the file's text. Fails: fabric's own ValidationError for a plan it refuses. Feeds: main."""
    plan = {"site": "lab", "block": 1, "vlans": [{"id": 40, "name": "netboot", "access": "full"}], "networks": [],
            "domain_options": {"options": [], "option_defs": [], "client_classes": []},
            "site_options": {"options": [], "option_defs": [], "client_classes": []},
            "subnets": [{"name": "netboot", "cidr": SUBNET, "vlan": 40, "gateway": "10.88.40.1", "dhcp": True,
                         "id": 40, "relay": "", "notes": "", "allow_overlap": "", "options": [],
                         "netboot": {"server": ADDR, "bios": "undionly.kpxe", "uefi": "ipxe.efi",
                                     "ipxe": f"http://{ADDR}:8080/boot.ipxe"},
                         "ranges": [{"kind": "dhcp", "first": "10.88.40.100", "last": "10.88.40.150"}],
                         "addresses": []}]}
    out = plan_to_dhcp(plan)
    v = {"deploy_base_dir": W, "domain": "lab.test", "install_kea": True, "ip_kea_ddns": ADDR, "ip_bind9": ADDR,
         "host_ip": ADDR, "service_users": {"kea": {"uid": 915, "gid": 915}}, "image_kea": KEA_IMAGE,
         "dns": {"dynamic_zone_var": {"A": out["records"]}},
         "dhcp": {"interfaces": [iface], "lease_time": 600, "ddns": False, "subnets": out["subnets"],
                  "options": out["options"], "option_defs": out["option_defs"],
                  "client_classes": out["client_classes"]}}
    v["dhcp"] = normalize_dhcp(v)
    return jinja_env(os.path.join(REPO, "templates")).get_template("kea/kea-dhcp4.conf.j2").render(**v)


class Handler(http.server.BaseHTTPRequestHandler):
    """The stand-in boot server's web side: one script, and a record of who fetched it."""

    def do_GET(self):
        FETCHED.append((self.client_address[0], self.path, self.headers.get("User-Agent", "")))
        if self.path != "/boot.ipxe":
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(SCRIPT)))
        self.end_headers()
        self.wfile.write(SCRIPT)

    def log_message(self, *args):
        pass


def leases():
    """Purpose: who Kea gave which address. Inputs: none. Returns: dict MAC -> address. Fails: never (no file yet
    is no lease). Feeds: main, report."""
    out = {}
    try:
        with open(f"{W}/leases/kea-leases4.csv") as f:
            for row in csv.DictReader(f):
                out[row["hwaddr"].lower()] = row["address"]
    except OSError:
        pass
    return out


def report():
    """Purpose: the checks, from what Kea, the TFTP server, the web server and the capture recorded.
    Inputs:  none (reads the containers' logs). Returns: nothing; prints PASS/FAIL lines and what each firmware sent.
    Fails:   never. Feeds: main."""
    dump = sh(["docker", "logs", DUMP], ok=False)
    packets = re.split(r"\n(?=\d\d:\d\d:\d\d\.\d+ )", dump.stdout)
    tftp = sh(["docker", "logs", TFTP], ok=False)
    tftp = tftp.stdout + tftp.stderr
    got = leases()
    for mac, (name, kind, arch, boot) in MACHINES.items():
        mine = [p for p in packets if mac in p.lower() and "Request from" in p]
        archs = sorted({m for p in mine for m in re.findall(r"ARCH[^\n]*?:\s*(\S+)", p)})
        vendors = sorted({m for p in mine for m in re.findall(r"Vendor-Class[^\n]*?\"([^\"]*)\"", p)})
        # iPXE sends its user class as bare text, which tcpdump prints as an invalid option: the option is the sign
        as_ipxe = [p for p in mine if "User-Class (77)" in p]
        ip = got.get(mac)
        print(f"--- {name} ({kind}): address {ip}; option 93 seen: {archs}; option 60 seen: {vendors}; "
              f"requests: {len(mine)}, of them as iPXE: {len(as_ipxe)}")
        check(f"{name} asks Kea and gets an address", ip is not None, dump.stdout[-600:])
        check(f"{name} says it is a {kind} machine (option 93 = {arch})",
              any(a.lstrip("0") == arch.lstrip("0") or (a.strip("0") == "" and arch == "0") for a in archs), archs)
        check(f"{name} fetches its kind's file from the boot server by TFTP ({boot})",
              bool(ip) and re.search(rf"sent /usr/lib/ipxe/{re.escape(boot)} to {re.escape(ip or '-')}\b", tftp) is not None,
              tftp[-600:])
        check(f"{name} asks again as iPXE and is given the script's URL, not the binary again",
              bool(as_ipxe) and bool(ip) and any(c == ip and p == "/boot.ipxe" for c, p, _ in FETCHED)
              and f'file "http://{ADDR}:8080/boot.ipxe"' in dump.stdout, (len(as_ipxe), FETCHED))
        ua = sorted({u for c, p, u in FETCHED if c == ip})
        print(f"    fetched by: {ua}")
    with open(f"{W}/capture.txt", "w") as f:
        f.write(dump.stdout)


def main():
    """Purpose: the whole run: set up, wait for the machines, report, clean up.
    Inputs:  --wait SECONDS (default 600): the longest it waits for both machines to fetch the script.
    Returns: exit status 0 when every check passed, 1 otherwise.
    Fails:   SystemExit when the interface is missing or a container does not start. Feeds: netboot_boot.sh."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--wait", type=int, default=600)
    wait = ap.parse_args().wait
    iface = nic()
    names = (KEA, TFTP, DUMP)
    sh(["docker", "rm", "-f", *names], ok=False)
    shutil.rmtree(W, ignore_errors=True)
    for d in ("config", "leases", "run"):
        os.makedirs(f"{W}/{d}")
    os.chmod(f"{W}/run", 0o750)                     # Kea refuses a socket folder wider than this
    added = False
    try:
        sh(["ip", "link", "set", iface, "up"])
        if f"{ADDR}/" not in sh(["ip", "-o", "-4", "addr", "show", "dev", iface]).stdout:
            sh(["ip", "addr", "add", f"{ADDR}/24", "dev", iface])
            added = True
        build = build_kea_image()
        if build.returncode != 0:
            raise SystemExit("Kea's image did not build: " + build.stderr[-600:])
        debian = read_images_lock(os.path.join(REPO, "config"))["debian"]["ref"]
        sh(["docker", "build", "-q", "-t", HELPER, "-"], input=f"FROM {debian}\nRUN apt-get update && apt-get install -y "
           "--no-install-recommends dnsmasq-base ipxe tcpdump && rm -rf /var/lib/apt/lists/*\n")
        with open(f"{W}/config/kea-dhcp4.conf", "w") as f:
            f.write(kea_config(iface))
        sh(["docker", "run", "-d", "--name", DUMP, "--network", "host", "--cap-drop", "ALL", "--cap-add", "NET_RAW",
            "--cap-add", "NET_ADMIN", HELPER, "tcpdump", "-Z", "root", "-i", iface, "-l", "-n", "-vvv", "udp and (port 67 or port 68)"])
        sh(["docker", "run", "-d", "--name", KEA, "--network", "host", "--read-only", "--memory", "96m",
            "--security-opt", "no-new-privileges:true", "--cap-drop", "ALL", "--cap-add", "NET_RAW", "--cap-add",
            "NET_BIND_SERVICE", "--tmpfs", "/tmp", "-v", f"{W}/config:/config:ro", "-v", f"{W}/leases:/var/lib/kea",
            "-v", f"{W}/run:/run/kea", KEA_IMAGE, "sh", "-c",
            "rm -f /run/kea/*.pid && exec /usr/sbin/kea-dhcp4 -c /config/kea-dhcp4.conf"])
        sh(["docker", "run", "-d", "--name", TFTP, "--network", "host", "--cap-drop", "ALL", "--cap-add",
            "NET_BIND_SERVICE", "--cap-add", "SETGID", "--cap-add", "SETUID", HELPER, "dnsmasq", "--keep-in-foreground", "--port=0", "--enable-tftp",
            "--tftp-root=/usr/lib/ipxe", f"--listen-address={ADDR}", "--bind-interfaces", "--user=root", "--group=root",
            "--log-facility=-"])
        web = http.server.ThreadingHTTPServer((ADDR, 8080), Handler)
        threading.Thread(target=web.serve_forever, daemon=True).start()
        time.sleep(5)
        for n in names:
            if sh(["docker", "inspect", "-f", "{{.State.Running}}", n], ok=False).stdout.strip() != "true":
                logs = sh(["docker", "logs", n], ok=False)
                raise SystemExit(f"{n} is not running: {(logs.stdout + logs.stderr)[-800:]}")
        open(f"{W}/ready", "w").close()
        print(f"ready: Kea on {iface} ({ADDR}), TFTP and the web server beside it; waiting up to {wait} s", flush=True)
        end = time.time() + wait
        while time.time() < end:
            got = leases()
            if all(any(c == got.get(mac) for c, p, _ in FETCHED if p == "/boot.ipxe") for mac in MACHINES):
                break
            time.sleep(3)
        time.sleep(3)
        report()
        print("all passed (0 failures)" if FAILED == 0 else f"FAILED ({FAILED} failures)")
    finally:
        try:
            shutil.copy(f"{W}/capture.txt", "/tmp/fabric-netboot-capture.txt")
        except OSError:
            pass
        sh(["docker", "rm", "-f", *names], ok=False)
        sh(["docker", "rmi", HELPER], ok=False)
        if added:
            sh(["ip", "addr", "del", f"{ADDR}/24", "dev", iface], ok=False)
        shutil.rmtree(W, ignore_errors=True)
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
