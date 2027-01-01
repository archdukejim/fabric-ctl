import subprocess

from fabriclib.common.systemctl_up import systemctl_up
from fabriclib.common.console import info, ok
from fabriclib.common.wait_healthy import wait_healthy
from fabriclib.dns.file_zones import file_zones
from fabriclib.samba.same_domain import same_domain
from fabriclib.setup.errors import SetupError


def run(ctx):
    """Purpose: start the two services certificate minting depends on — BIND9 (step-ca resolves names through
             it) and Step-CA — then check every zone file loads (file_zones: in same-domain mode the domain's own
             zone has none, and that is said).
    Inputs:  ctx — SetupContext: vars.domain, vars.ad_domain, vars.dns (zone keys; "dynamic_zone_var" means the
             main domain), service user bind.
    Returns: None; units bind9 and stepca enabled and started, both containers healthy, every zone valid.
    Fails:   CalledProcessError from `systemctl enable --now`; SetupError when a container is not healthy within
             600 s (last 40 log lines included) or `named-checkzone` rejects a zone.
    Feeds:   setup step `bootstrap`, run by run_setup via STEPS."""
    info("starting bind9 and step-ca (images build on first start)")
    systemctl_up(["bind9", "stepca"], enable=True)
    for container in ("bind9", "step-ca"):
        healthy, why = wait_healthy(container, timeout=600)
        if not healthy:
            logs = subprocess.run(["docker", "logs", "--tail", "40", container], capture_output=True, text=True)
            raise SetupError(f"{container} did not become healthy ({why}):\n{logs.stdout}{logs.stderr}")
        ok(f"{container} healthy")

    uid = ctx.uid("bind")[0]
    if same_domain(ctx.vars):                  # no file to check: the zone is AD's (manual 1.4.1.15)
        info(f"zone {ctx.vars['domain']}: the directory's own (same-domain mode); fabric's records are published "
             "in it once the domain controller runs")
    for zone, _records in file_zones(ctx.vars):
        res = subprocess.run(["docker", "exec", "-u", str(uid), "bind9", "named-checkzone", zone,
                              f"/var/lib/bind/db.{zone}"], capture_output=True, text=True)
        if res.returncode != 0:
            raise SetupError(f"zone {zone} does not load:\n{res.stdout}{res.stderr}")
        ok(f"zone {zone} valid")
