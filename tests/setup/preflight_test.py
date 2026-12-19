#!/usr/bin/env python3
"""Preflight's memory check (setup/preflight, manual 1.2.6.1): the same 4 GB minimum as the settings' (2.1.2.3), with
or without Keycloak. A 4 GB host passes, also one whose crash kernel's reservation leaves MemTotal at 3.32 GiB
(2.3.1.57); a smaller one is refused, saying what it has and what fabric needs. The real host_ram_gb on files written
here; the host's other facts (root, architecture, OS, cgroups, ports) stood in for, all good.

    python3 tests/setup/preflight_test.py
"""
import io
import os
import sys
import tempfile
import types

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "src"))
from fabriclib.setup import preflight  # noqa: E402
from fabriclib.setup.errors import SetupError  # noqa: E402
from fabriclib.system.host_ram_gb import host_ram_gb  # noqa: E402

FAILED = 0
D = tempfile.mkdtemp(prefix="fabric-preflight-")
HOST = {"/etc/os-release": 'ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04 LTS"\n',
        "/sys/fs/cgroup/cgroup.controllers": "cpu memory pids\n"}


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {detail}"))


def preflight_on(memtotal_kb, crash=0, keycloak=True):
    """Run preflight on a host with this memory: (the refusal or None, the warnings)."""
    meminfo, crash_size = os.path.join(D, "meminfo"), os.path.join(D, "crash")
    with open(meminfo, "w") as f:
        f.write("" if memtotal_kb is None else f"MemTotal:       {memtotal_kb} kB\n")
    with open(crash_size, "w") as f:
        f.write(f"{crash}\n")
    warned = []
    preflight.host_ram_gb = lambda: host_ram_gb(meminfo, crash_size)
    preflight.warn = warned.append
    try:
        preflight.run(types.SimpleNamespace(vars={"install_keycloak": keycloak}, offline=False))
    except SetupError as e:
        return str(e), warned
    return None, warned


preflight.os = types.SimpleNamespace(geteuid=lambda: 0)
preflight.platform = types.SimpleNamespace(machine=lambda: "x86_64")
preflight.open = lambda path: io.StringIO(HOST[path])
preflight._foreign_listeners = lambda: []

for keycloak in (True, False):
    which = "with Keycloak" if keycloak else "without Keycloak"
    got = preflight_on(4068000, keycloak=keycloak)
    check(f"positive: a 4 GB Pi (3.88 GiB) passes {which}", got == (None, []), got)
    got = preflight_on(3478964, 536870912, keycloak)
    check(f"positive: a 4 GB host with 512 MB for the crash kernel (3.32 GiB) passes {which}", got == (None, []), got)
    got = preflight_on(3000000, keycloak=keycloak)
    check(f"negative: a 3 GB host is refused {which}, naming what it has and the minimum",
          got[0] and "this host has 3 GB of memory: fabric needs at least 4 GB" in got[0], got)
got = preflight_on(3478964)
check("negative: the same 3.32 GiB with nothing reserved is 3 GB, refused", got[0] and "has 3 GB" in got[0], got)
got = preflight_on(None)
check("negative: memory that cannot be read is said, not refused as 0 GB",
      got[0] is None and any("could not be read" in w for w in got[1]), got)

print(f"\n{'all passed' if not FAILED else f'{FAILED} failed'}")
sys.exit(1 if FAILED else 0)
