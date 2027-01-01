import os

from fabriclib.secrets.save_secrets import save_secrets


def place_radius_secrets(config_dir, kept, old_secrets):
    """Purpose: with the carry-over's `settings` part (manual 1.3.7.NEW-file): the shared secret of each RADIUS
             client the carried settings name, put into fabric's secrets file before setup, so setup keeps it
             (merge_radius_clients makes a new one only when none is there). An access point or a switch holds
             its copy of that secret: made new, every one of them would have to be set up again.
    Inputs:  config_dir — fabric's config folder (made 0700); kept — the carried settings (radius_clients);
             old_secrets — the source's own secrets (radius_secrets), or None.
    Returns: sorted names of the clients whose secret was placed ([] when the source has none).
    Fails:   OSError writing the secrets file.
    Feeds:   carryover/run_carry_over_command."""
    have = (old_secrets or {}).get("radius_secrets") or {}
    names = [str(c.get("name")) for c in kept.get("radius_clients") or [] if isinstance(c, dict)]
    take = {name: have[name] for name in names if have.get(name)}
    if take:
        os.makedirs(config_dir, mode=0o700, exist_ok=True)
        save_secrets({"radius_secrets": take}, os.path.join(config_dir, "fabric-secrets.yml"))
    return sorted(take)
