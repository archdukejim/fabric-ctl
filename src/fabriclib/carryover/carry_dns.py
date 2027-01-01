import json
import os
import subprocess

from fabriclib.carryover.merge_dns import merge_dns
from fabriclib.common.errors import ValidationError
from fabriclib.common.load_vars import load_vars
from fabriclib.common.save_vars import save_vars
from fabriclib.common.vars_lock import vars_lock
from fabriclib.dns.ad_zone.refuse_held_name import refuse_held_name
from fabriclib.dns.ad_zone.zone_request import zone_request
from fabriclib.secrets.save_secrets import save_secrets


def _asked_once(request):
    """Purpose: the DC asked once for each question, however many records are checked against its answer.
    Inputs:  request — the call to the DC (zone_request).
    Returns: callable(req) giving the first answer again, or raising the first refusal again.
    Fails:   never (the callable raises what request raised).
    Feeds:   carry_dns."""
    seen = {}

    def ask(req):
        key = json.dumps(req, sort_keys=True)
        if key not in seen:
            try:
                seen[key] = request(req)
            except ValidationError as exc:
                seen[key] = exc
        if isinstance(seen[key], Exception):
            raise seen[key]
        return seen[key]
    return ask


def _apply():
    """Purpose: `fabricctl --apply`, its output on the terminal.
    Inputs:  none.
    Returns: None.
    Fails:   ValidationError when the apply fails.
    Feeds:   carry_dns (the default apply)."""
    if subprocess.run(["fabricctl", "--apply"]).returncode != 0:
        raise ValidationError("`fabricctl --apply` failed (its own lines above say why)")


def carry_dns(config_dir, old, old_secrets, dry=False, apply=None, request=zone_request):
    """Purpose: the carry-over's `dns` part on a set-up install (manual 1.3.7.16.2, 1.3.7.NEW-file): the source's zones,
             records, TSIG keys with their secrets, ACLs and linked zones added where nothing of the same name is
             here (merge_dns), each new key's secret saved before its key so the apply never makes another, then
             an apply, which publishes them as this install's mode does (1.4.1.15). When the apply refuses them,
             the settings and secrets are put back as they were and the apply is run again.
    Inputs:  config_dir — fabric's config folder (vars.yaml, fabric-secrets.yml); old — the source's vars.yaml;
             old_secrets — the source's own secrets, or None when not read (a plan); dry — True to change
             nothing; apply — callable running the apply (tests), default `fabricctl --apply`; request — the call
             to the DC for the names it holds (same-domain mode).
    Returns: {"added": [str], "listed": [(what, why)]}.
    Fails:   ValidationError from merge_dns (a source that is not fabric's), save_secrets (OpenBao locked: nothing
             is changed), or saying the apply refused the carried settings and they were taken out again; OSError.
    Feeds:   carryover/run_carry_over_command, carryover/plan_carry_over."""
    vars_file = os.path.join(config_dir, "vars.yaml")
    secrets_file = os.path.join(config_dir, "fabric-secrets.yml")
    ask = _asked_once(request)
    with vars_lock():
        before = load_vars(vars_file)
        data, secrets, added, listed = merge_dns(
            before, old, old_secrets, lambda key, rtype, name: refuse_held_name(before, key, rtype, name, request=ask))
        if dry or not added:
            return {"added": added, "listed": listed}
        if secrets:
            save_secrets(secrets, secrets_file, v=before)
        save_vars(data, vars_file)
    try:
        (apply or _apply)()
    except (ValidationError, subprocess.CalledProcessError) as exc:
        with vars_lock():
            save_vars(before, vars_file)
            if secrets:
                save_secrets({"tsig_secrets": {name: None for name in secrets["tsig_secrets"]}}, secrets_file,
                             v=before)
        try:
            (apply or _apply)()
        except (ValidationError, subprocess.CalledProcessError):
            pass                                  # said below: the operator runs it once the cause is gone
        raise ValidationError(f"the apply refused the carried DNS settings, and they were taken out again: {exc}. "
                              "Run `sudo fabricctl --apply` to check the install is as it was") from None
    return {"added": added, "listed": listed}
