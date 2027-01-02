"""The pinning script's edit of the lock (scripts/images/pin_published.py, manual 3.14.1.4). Pure text; no Docker.

Found at the 0.12.0 release candidate: an entry with `pending` before `source` kept its old source hash beside the
new one, and the old one, read last, made the freshly pinned image look stale.
"""
import os
import sys

import yaml

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[:0] = [os.path.join(REPO, "src"), os.path.join(REPO, "scripts", "images")]
from fabriclib.common.errors import ValidationError  # noqa: E402
from pin_published import _pin_line  # noqa: E402

FAIL = 0
OLD, NEW = "sha256:" + "a" * 64, "sha256:" + "b" * 64
WAYS = {
    "pinned before": f'tag: "1", digest: "{OLD}", source: "{OLD}"',
    "pending before source": f'tag: "1", digest: "", pending: "why, \\"so\\"", source: "{OLD}"'.replace('\\"', "'"),
    "source before pending": f'tag: "1", digest: "", source: "{OLD}", account: webui, ids: "606:606", pending: "why"',
    "never pinned": 'tag: "1", digest: "", pending: "new"',
}


def check(name, ok, detail=""):
    global FAIL
    FAIL += not ok
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  -> {detail}"))


for way, fields in WAYS.items():
    lock = f"published:\n  images:\n    bind9: {{var: image_fabric_bind9, tag: \"1\"}}\n" \
           f"    webui:      {{var: image_fabric_webui, {fields}}}\n"
    out = _pin_line(lock, "webui", "2-rc.1", NEW, NEW)
    entry = yaml.safe_load(out)["published"]["images"]["webui"]
    kept = {"account": "webui", "ids": "606:606"} if "account" in fields else {}
    check(f"pinning an image {way}: its tag, digest and source once each, no pending, the rest kept",
          entry == {"var": "image_fabric_webui", "tag": "2-rc.1", "digest": NEW, "source": NEW, **kept}
          and out.count("source:") == 1 and out.splitlines()[2] == lock.splitlines()[2], out)
try:
    _pin_line("published:\n", "webui", "2", NEW, NEW)
    check("an image the lock does not list is refused", False)
except ValidationError as e:
    check("an image the lock does not list is refused", "webui" in str(e), e)
sys.exit(1 if FAIL else 0)
