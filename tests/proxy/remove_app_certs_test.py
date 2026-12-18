#!/usr/bin/env python3
"""The certificates of apps no longer served (proxy/remove_app_certs; manual 1.8.10.8): revoked by their leaf, then
removed; a served app's kept; a revocation that fails is said and the folder still goes. Revocation is a recorded
stand-in here (the pki suite tests revoke_cert itself).

    python3 tests/proxy/remove_app_certs_test.py
"""
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))
from fabriclib.common.errors import ValidationError  # noqa: E402
from fabriclib.proxy.remove_app_certs import remove_app_certs  # noqa: E402

FAILED = 0


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {detail}"))


LEAF = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
CHAIN = LEAF + "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n"
base = tempfile.mkdtemp()
try:
    for n in ("grafana", "wiki", "old"):
        os.makedirs(os.path.join(base, "nginx", "certs", "apps", n))
        with open(os.path.join(base, "nginx", "certs", "apps", n, "fullchain.pem"), "w") as f:
            f.write(CHAIN)
    calls = []

    def revoke(v, actor, target, reason, source, pem):
        calls.append((actor, reason, source, pem))
        if len(calls) == 2:
            raise ValidationError("already revoked")

    got = remove_app_certs({}, base, {"grafana"}, "alice", "web", revoke)
    left = sorted(os.listdir(os.path.join(base, "nginx", "certs", "apps")))
    check("positive: each app no longer served is revoked by its leaf alone, then removed; a served one kept",
          got["removed"] == ["old", "wiki"] and left == ["grafana"] and calls[0] == ("alice", "cessationOfOperation",
                                                                                      "web", LEAF), (got, calls))
    check("negative: a revocation that fails is said, and the folder still goes",
          got["errors"] == {"wiki": "already revoked"}, got)
    check("positive: no apps' folder: nothing to do", remove_app_certs({}, os.path.join(base, "x"), set(), "a", "cli",
                                                                       revoke) == {"removed": [], "errors": {}})
finally:
    shutil.rmtree(base)
print(f"\n{'all passed' if not FAILED else f'{FAILED} failed'}")
sys.exit(1 if FAILED else 0)
