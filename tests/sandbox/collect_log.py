#!/usr/bin/env python3
"""In the sandbox's box (manual 1.12.3.NEW-read-on-demand): start a read of the resolver's log as fabric-agent does for
the console (start_log_collect: the timer's own unit, nothing waited for), and see the collector run: the log's time
(ingest.json) moves within a minute. Prints "ok <seconds>" or why not.

    python3 /root/collect_log.py
"""
import os
import sys
import time

sys.path.insert(0, "/opt/fabric/lib")
from fabriclib.common.load_vars import load_vars  # noqa: E402
from fabriclib.dns_filter.common.resolver_paths import resolver_paths  # noqa: E402
from fabriclib.dns_filter.start_log_collect import start_log_collect  # noqa: E402

v = load_vars()
place = os.path.join(resolver_paths(v)["root"], "ingest.json")
t0 = time.time()
time.sleep(1.1)                     # so a run a moment ago is not taken for this one
began = time.time()
answer = start_log_collect(v)
if time.time() - began > 5:
    sys.exit(f"the start waited {time.time() - began:.1f} s: it must return at once")
if answer.get("collecting") is not True:
    sys.exit(f"unexpected answer: {answer}")
for _ in range(60):
    if os.path.exists(place) and os.path.getmtime(place) > t0 + 1:
        print(f"ok {time.time() - began:.1f}")
        sys.exit(0)
    time.sleep(1)
sys.exit("the log's time did not move in 60 s: systemctl status fabric-dns-log.service")
