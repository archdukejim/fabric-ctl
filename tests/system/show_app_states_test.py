#!/usr/bin/env python3
"""`fabricctl status`'s proxied apps (system/show_app_states; manual 1.8.10.13): each app with its state and upstream,
why when it failed; "none" without apps. The states themselves: tests/proxy/nginx_apps_check.py (real nginx).

    python3 tests/system/show_app_states_test.py
"""
import contextlib
import io
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))
from fabriclib.system.show_app_states import show_app_states  # noqa: E402

FAILED = 0


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {detail}"))


def shown(rows):
    asked = []
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        show_app_states({"x": 1}, "/opt", states=lambda v, b, live: asked.append((b, live)) or rows)
    return out.getvalue(), asked


text, asked = shown([{"fqdn": "grafana.lab.example", "state": "up", "upstream": "http://grafana:3000", "why": ""},
                     {"fqdn": "old.lab.example", "state": "failed", "upstream": "http://old:80",
                      "why": "nginx refused its file"}])
check("each app with its state and upstream, why when it failed, asked live at the deploy base",
      "proxied apps:" in text and "grafana.lab.example" in text and " up " in text
      and "failed" in text and "(nginx refused its file)" in text and asked == [("/opt", True)], text)
text, _ = shown([])
check("negative: no app: says none", text.strip().endswith("none"), text)

print("FAILED" if FAILED else "all passed")
sys.exit(1 if FAILED else 0)
