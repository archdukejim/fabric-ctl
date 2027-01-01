import os

from fabriclib.carryover.carried_settings import carried_settings
from fabriclib.carryover.carry_dns import carry_dns
from fabriclib.carryover.parts import BEFORE_SETUP, BUILT, ORDER
from fabriclib.dns.ad_zone.zone_request import zone_request
from fabriclib.dns.constants import RECORD_TYPES
from fabriclib.pki.common.cert_fingerprint import cert_fingerprint


def plan_carry_over(base, config_dir, manifest, old, set_up, request=zone_request):
    """Purpose: what a carry-over from this source would do here, part by part, with nothing changed (manual
             1.3.7.16.2: each part shows what it will do before it does it; 1.3.7.NEW-file: only the manifest and the
             settings are opened).
    Inputs:  base — this install's root; config_dir — fabric's config folder; manifest — the source's manifest;
             old — the source's vars.yaml; set_up — whether fabric is set up here; request — the call to the DC
             (tests).
    Returns: [{"part", "runs": bool (it can run here now), "lines": [str]}] in the parts' order.
    Fails:   ValidationError from carry_dns (a source that is not fabric's); OSError.
    Feeds:   carryover/run_carry_over_command (`plan`, and before `run` asks)."""
    feeds = manifest.get("carry_over") or []
    out = []
    for part in ORDER:
        lines, runs = [], part in BUILT and part in feeds and (part in BEFORE_SETUP) != set_up
        if part not in BUILT:
            lines.append("not built in this release (manual 1.3.7.NEW-file): nothing is carried")
        elif part not in feeds:
            lines.append("the file does not hold it")
        elif part in BEFORE_SETUP and set_up:
            lines.append("runs before setup, and fabric is set up here: nothing is done")
        elif part not in BEFORE_SETUP and not set_up:
            lines.append("runs once fabric is set up here")
        if part == "settings" and runs:
            kept, left = carried_settings(old, ("settings",))
            lines.append(f"{len(kept)} settings written to a settings file for setup; setup asks for the "
                         f"{len(left)} left out (the domain, the AD domain, the host's own)")
        if part == "pki" and runs:
            want, here = manifest.get("ca_fingerprint") or "", ""
            root = os.path.join(base, "stepca", "data", "certs", "root_ca.crt")
            if os.path.exists(root):
                with open(root) as f:
                    here = cert_fingerprint(f.read())
            if not want:
                runs = False
                lines.append("the old install had no CA")
            elif here == want:
                lines.append(f"this install's CA is that CA already (root {want})")
            elif here:
                runs = False
                lines.append(f"refused: this install has a CA of its own already (root {here})")
            else:
                lines.append(f"the CA put in place whole, before setup (root {want}): every machine that trusts "
                             "it keeps trusting it")
        if part == "dns" and runs:
            did = carry_dns(config_dir, old, None, dry=True, request=request)
            lines += [f"add: {what}" for what in did["added"]] or ["nothing to add"]
            lines += [f"left: {what} — {why}" for what, why in did["listed"]]
        elif part == "dns" and part in feeds and not set_up:
            zones = [z for z in (old.get("dns") or {}).values() if isinstance(z, dict)]
            lines.append(f"the file holds {len(zones)} zone(s), "
                         f"{sum(len(z.get(t) or []) for z in zones for t in RECORD_TYPES)} record(s) and "
                         f"{len(old.get('tsig_keys') or [])} TSIG key(s)")
        out.append({"part": part, "runs": runs, "lines": lines})
    return out
