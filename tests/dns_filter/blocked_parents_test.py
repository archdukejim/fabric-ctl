#!/usr/bin/env python3
"""The warning that a list blocks a domain above fabric's own (`dns_filter/blocked_parents`; manual
1.12.3.NEW-parent-blocked): which domains are asked, and what each answer of AdGuard's means. Its answers are made here;
`tests/resolver/run.py` asks the real one.

    python3 tests/dns_filter/blocked_parents_test.py
"""
import os
import sys
import urllib.parse

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))
from fabriclib.common.errors import ValidationError  # noqa: E402
from fabriclib.dns_filter.blocked_parents import blocked_parents  # noqa: E402
from fabriclib.dns_filter.common.list_id import list_id  # noqa: E402

FAILED = 0


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {detail}"))


URL = "https://lists.example/tlds.txt"
V = {"domain": "lan.home.example.com", "dns_filter_lists": [{"name": "Top-level domains", "url": URL, "enabled": True}]}
STATUS = {"filters": [{"id": 7, "url": f"/lists/{list_id(URL)}.txt"}]}


def adguard(answers, asked):
    def call(v, password, method, path, **kw):
        if path == "/control/filtering/status":
            return STATUS
        name = urllib.parse.parse_qs(path.split("?", 1)[1])["name"][0]
        asked.append(name)
        return answers.get(name, {"reason": "NotFilteredNotFound"})
    return call


asked = []
BLOCK = {"reason": "FilteredBlackList", "rules": [{"filter_list_id": 7, "text": "||com^"}]}
out = blocked_parents(V, "pw", adguard({"com": BLOCK, "example.com": BLOCK}, asked))
check("every domain above fabric's own is asked, nearest first; fabric's own is not",
      asked == ["home.example.com", "example.com", "com"], asked)
check("a domain a list blocks is named with the list", out == {"error": "", "blocked": [
    {"name": "example.com", "lists": ["Top-level domains"]}, {"name": "com", "lists": ["Top-level domains"]}]}, out)
out = blocked_parents(V, "pw", adguard({"example.com": {"reason": "NotFilteredWhiteList", "rules": [{"text": "@@"}]}}, []))
check("negative: nothing blocked, or the owner's allow: no warning", out == {"blocked": [], "error": ""}, out)
out = blocked_parents(V, "pw", adguard({"com": {"reason": "FilteredBlackList", "rules": [{"filter_list_id": 0}]}}, []))
check("negative: the owner's own rule blocks it: meant, no warning", out["blocked"] == [], out)
asked = []
for domain in ("lan", "", None):
    out = blocked_parents({**V, "domain": domain}, "pw", adguard({}, asked))
check("negative: a domain with nothing above it asks nothing", asked == [] and out["blocked"] == [], asked)


def down(*a, **k):
    raise ValidationError("AdGuard Home is not answering: refused")


out = blocked_parents(V, "pw", down)
check("negative: AdGuard not answering: no warning, and why", out["blocked"] == [] and "not answering" in out["error"], out)

sys.exit(1 if FAILED else 0)
