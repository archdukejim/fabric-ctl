#!/usr/bin/env python3
"""Before nginx starts (proxy/prestart_apps, copy_apps_set, load_apps_state, save_apps_state; manual 1.8.10.11): apps.d,
else the last good set, else none; the apps left out marked failed; nginx never kept from starting. nginx's own test is
replaced here by one that refuses a file holding "broken"; tests/nginx_check.sh runs the real one.

    python3 tests/proxy/prestart_apps_test.py
"""
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))
from fabriclib.common.errors import ValidationError  # noqa: E402
from fabriclib.proxy.load_apps_state import load_apps_state  # noqa: E402
from fabriclib.proxy.prestart_apps import prestart_apps  # noqa: E402

FAILED = 0


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {detail}"))


def fake_test(v, base, folder):
    for f in os.listdir(folder):
        if "broken" in open(os.path.join(folder, f)).read():
            raise ValidationError(f"nginx: [emerg] unknown directive in /etc/nginx/apps.d/{f}:3")
    return True


def put(cfg, name, files):
    d = os.path.join(cfg, name)
    os.makedirs(d, exist_ok=True)
    for f in os.listdir(d):
        os.remove(os.path.join(d, f))
    for n, text in files.items():
        with open(os.path.join(d, f"{n}.conf"), "w") as f:
            f.write(text)


V = {"proxied_apps": [{"name": "a"}, {"name": "b"}, {"name": "c", "enabled": False}]}
base = tempfile.mkdtemp()
cfg = os.path.join(base, "nginx", "config")
state = os.path.join(base, "state.json")
try:
    run = os.path.join(cfg, "apps.run")
    put(cfg, "apps.d", {"a": "ok", "b": "ok"})
    put(cfg, "apps.good", {"a": "ok"})
    chosen = prestart_apps(V, base, fake_test, state)
    st = load_apps_state(state)
    check("positive: apps.d tested and given to nginx", chosen == "apps.d" and sorted(os.listdir(run))
          == ["a.conf", "b.conf"] and st["running"] == "apps.d" and st["failed"] == {}, (chosen, st))

    put(cfg, "apps.d", {"a": "ok", "b": "broken"})
    chosen = prestart_apps(V, base, fake_test, state)
    st = load_apps_state(state)
    check("negative: apps.d refused: the last good set instead, b marked failed with nginx's reason",
          chosen == "apps.good" and os.listdir(run) == ["a.conf"] and "b" in st["failed"]
          and "unknown directive" in st["failed"]["b"] and "c" not in st["failed"], (chosen, st))

    put(cfg, "apps.good", {"a": "broken"})
    chosen = prestart_apps(V, base, fake_test, state)
    st = load_apps_state(state)
    check("negative: both refused: none, nginx starts with fabric's names alone, every app failed",
          chosen == "none" and os.listdir(run) == [] and sorted(st["failed"]) == ["a", "b"], (chosen, st))

    def crash(v, b, folder):
        raise RuntimeError("docker went away")
    put(cfg, "apps.run", {"a": "ok"})
    chosen = prestart_apps(V, base, crash, state)
    check("negative: anything unexpected leaves apps.run empty and is said, never raised",
          chosen == "none" and os.listdir(run) == [] and "docker went away" in load_apps_state(state)["why"])

    shutil.rmtree(cfg)
    chosen = prestart_apps({}, base, fake_test, state)
    check("positive: a host with no apps at all: an empty apps.run made", chosen == "none" and os.listdir(run) == [])
    check("positive: no record yet reads as empty", load_apps_state(os.path.join(base, "none.json"))["running"] == "")
    with open(state, "w") as f:
        f.write("{not json")
    check("negative: a damaged record reads as empty, never raises", load_apps_state(state)["failed"] == {})
finally:
    shutil.rmtree(base)
print(f"\n{'all passed' if not FAILED else f'{FAILED} failed'}")
sys.exit(1 if FAILED else 0)
