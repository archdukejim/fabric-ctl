import os
import subprocess

from fabriclib.common.errors import ValidationError
from fabriclib.dns_filter.common.query_log_off import query_log_off
from fabriclib.dns_filter.common.resolver_paths import resolver_paths

UNIT = "fabric-dns-log.service"


def start_log_collect(v):
    """Purpose: start a read of the resolver's log into the query log now (manual 1.12.3.NEW-read-on-demand, decision
             2.1.12.NEW-collect-on-view): the timer's own unit, so one collector runs at a time and no request waits
             for it. Returns at once; the unit runs on (a unit already running is left to finish).
    Inputs:  v — rendered vars (install_resolver, install_keycloak, deploy_base_dir).
    Returns: {"collecting": True, "as_of": when the log was last read before this (epoch seconds; ingest.json's time)
             or None}.
    Fails:   ValidationError while the query log is off (saying why), or when systemd refuses to start the unit.
    Feeds:   agent/post_dns_filter (POST /v1/dns-filter/collect); tests/resolver/querylog.py."""
    off = query_log_off(v)
    if off:
        raise ValidationError(f"the query log is off: {off}")
    try:
        as_of = os.path.getmtime(os.path.join(resolver_paths(v)["root"], "ingest.json"))
    except OSError:
        as_of = None
    r = subprocess.run(["systemctl", "start", "--no-block", UNIT], capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        raise ValidationError(f"the query log's read could not start: {(r.stderr or r.stdout).strip()[-200:]}")
    return {"collecting": True, "as_of": as_of}
