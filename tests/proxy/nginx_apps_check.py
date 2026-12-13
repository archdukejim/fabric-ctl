#!/usr/bin/env python3
"""Proxied apps against real nginx (manual 1.8.10.10, 1.8.10.11), run by tests/nginx_check.sh after tests/render.py:
proxy/test_nginx_config on a good set and a broken one, and proxy/prestart_apps falling back to the last good set and to
none, each in a throwaway container of fabric's nginx image, as on a host.

    python3 tests/proxy/nginx_apps_check.py <render.py's output dir> <work dir with certs/ and conf.d/>
"""
import os
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.insert(0, os.path.join(ROOT, "tests"))
import yaml  # noqa: E402
from fabriclib.common.errors import ValidationError  # noqa: E402
from fabriclib.proxy.load_apps_state import load_apps_state  # noqa: E402
from fabriclib.proxy.prestart_apps import prestart_apps  # noqa: E402
from fabriclib.proxy.test_nginx_config import test_nginx_config  # noqa: E402

FAILED = 0


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {detail}"))


rendered, work = sys.argv[1], sys.argv[2]
image = os.popen(f"python3 {os.path.join(ROOT, 'tests', 'image_ref.py')} nginx").read().strip()
v = {**yaml.safe_load(open(os.path.join(rendered, "vars.yaml"))), "image_nginx": image,
     "proxied_apps": [{"name": "grafana"}, {"name": "wiki"}]}     # the apps render.py wrote
# a deploy base as a host has it: nginx's own files, and the apps' sets beside them
base = os.path.join(work, "base")
cfg = os.path.join(base, "nginx", "config")
os.makedirs(cfg, exist_ok=True)
shutil.copy(os.path.join(rendered, "nginx", "nginx.conf"), os.path.join(cfg, "nginx.conf"))
shutil.copytree(os.path.join(work, "conf.d"), os.path.join(cfg, "conf.d"), dirs_exist_ok=True)
shutil.copytree(os.path.join(work, "certs"), os.path.join(base, "nginx", "certs"), dirs_exist_ok=True)
good = os.path.join(rendered, "nginx", "apps.d")
shutil.copytree(good, os.path.join(cfg, "apps.good"), dirs_exist_ok=True)
broken = os.path.join(cfg, "apps.d")
shutil.copytree(good, broken, dirs_exist_ok=True)
with open(os.path.join(broken, "wiki.conf"), "a") as f:       # past fabric's checks: only nginx can tell
    f.write("\nserver { listen 443 ssl; server_name wiki2; no_such_directive on; }\n")
for root, dirs, files in os.walk(base):
    for n in dirs + files:
        os.chmod(os.path.join(root, n), 0o755 if n in dirs else 0o644)

check("positive: nginx accepts the rendered apps' files with fabric's nginx.conf (1.8.10.10 step 3)",
      test_nginx_config(v, base, good) is True)
try:
    test_nginx_config(v, base, broken)
    err = ""
except ValidationError as e:
    err = str(e)
check("negative: a file past fabric's checks that nginx refuses: refused with nginx's message, naming the file",
      "no_such_directive" in err and "wiki.conf" in err, err)
state = os.path.join(work, "apps-state.json")
chosen = prestart_apps(v, base, state_file=state)
st = load_apps_state(state)
check("negative: a start with a broken apps.d falls back to the last good set (1.8.10.11)",
      chosen == "apps.good" and sorted(os.listdir(os.path.join(cfg, "apps.run"))) == ["grafana.conf", "wiki.conf"]
      and "no_such_directive" in st["why"], (chosen, st))
with open(os.path.join(cfg, "apps.good", "grafana.conf"), "a") as f:
    f.write("\nbroken;\n")
chosen = prestart_apps(v, base, state_file=state)
st = load_apps_state(state)
check("negative: both sets broken: nginx starts with fabric's own names alone, every app marked failed",
      chosen == "none" and os.listdir(os.path.join(cfg, "apps.run")) == []
      and sorted(st["failed"]) == ["grafana", "wiki"], (chosen, st))
check("...each set's refusal names the file in its own folder, not where nginx tested it (apps.d)",
      os.path.join(cfg, "apps.good", "grafana.conf") in st["why"] and os.path.join(cfg, "apps.d", "wiki.conf")
      in st["why"] and "/etc/nginx/apps.d/" not in st["why"], st["why"])
check("positive: ...and that configuration (no apps) is one nginx accepts",
      test_nginx_config(v, base, os.path.join(cfg, "apps.run")) is True)
print(f"\n{'all passed' if not FAILED else f'{FAILED} failed'}")
sys.exit(1 if FAILED else 0)
