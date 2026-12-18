import os
import shutil
import subprocess

from fabriclib.common.errors import ValidationError
from fabriclib.deploy.install_service_units import install_service_units
from fabriclib.keycloak.ensure_apps_client import CLIENT_ID, ensure_apps_client
from fabriclib.keycloak.keycloak_admin import keycloak_admin
from fabriclib.keycloak.remove_retired_client import remove_retired_client
from fabriclib.proxy.write_gate_files import write_gate_files
from fabriclib.setup.errors import SetupError
from fabriclib.setup.start_unit import start_unit

UNIT, CONTAINER = "fabric-apps-auth", "apps-auth"


def _keycloak(v, secrets, admin, act):
    """Purpose: one change to Keycloak's `fabric-apps` client, its failures as one kind.
    Inputs:  v, secrets — for keycloak_admin; admin — keycloak_admin (tests); act — fn(kc, realm).
    Returns: act's answer.
    Fails:   ValidationError saying Keycloak did not take it, and why.
    Feeds:   sync_apps_gate."""
    try:
        kc, realm = admin(v, secrets)
        return act(kc, realm)
    except (SystemExit, OSError, KeyError, ImportError) as e:
        raise ValidationError(f"Keycloak did not take the sign-in gate's client {CLIENT_ID}: {e}") from None


def sync_apps_gate(paths, v, secrets, jinja_env, units, admin=keycloak_admin):
    """Purpose: the proxied apps' sign-in gate as the settings want it now (manual 1.8.10.9), for an apps Apply: while
             an app requires sign-in, its files, its unit and image, Keycloak's `fabric-apps` client with exactly
             those apps' callbacks, and the gate running and healthy; once none does, its unit stopped and removed
             and its folder deleted (its settings and secrets: nothing in it is kept, unlike a part turned
             off with data, install_service_units), and the client deleted.
    Inputs:  paths — deploy_paths(); v — rendered settings (install_apps_auth); secrets — fabric's (the gate's two,
             Keycloak's admin); jinja_env — the templates; units — service_units() (its fabric-apps-auth entry);
             admin — keycloak_admin (tests).
    Returns: {"gate": "running" | "started" | "restarted" | "removed" | "off", "client": "created" | "updated" |
             "removed" | "" (nothing to remove), "warning": "" or why the client could not be removed}.
    Fails:   while it is wanted: ValidationError when Keycloak does not take the client or the gate does not come up
             healthy (before nginx is given anything, so nothing of the apps changes: proxy/apply_apps). Taking it
             away never fails: a client Keycloak did not delete is a warning.
    Feeds:   proxy/apply_apps."""
    gate = [u for u in units if u["service"] == UNIT]
    if v.get("install_apps_auth"):
        changed = write_gate_files(v, secrets, jinja_env)
        svc = install_service_units(paths, v, gate)
        for folder in sorted(svc["rebuild"]):          # the pinned image, pulled once (1.14.2)
            compose = f"{paths['base']}/{folder}/docker-compose.yml"
            subprocess.run(["docker", "compose", "-f", compose, "pull", "-q"], capture_output=True, timeout=1200)
        if svc["daemon_reload"]:
            subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=30)
        client = _keycloak(v, secrets, admin, lambda kc, realm: ensure_apps_client(kc, realm, v,
                                                                                    secrets["apps_oidc_secret"]))
        try:
            how = start_unit(UNIT, CONTAINER, restart=changed or bool(svc["restart"]))
        except (SetupError, subprocess.CalledProcessError) as e:
            raise ValidationError(f"the sign-in gate (apps-auth) did not come up healthy: "
                                  f"{str(e).splitlines()[0] if str(e) else type(e).__name__}") from None
        return {"gate": how, "client": client, "warning": ""}
    svc = install_service_units(paths, v, gate)          # not enabled: stopped, disabled and its unit removed
    if svc["daemon_reload"]:
        subprocess.run(["systemctl", "daemon-reload"], capture_output=True, timeout=30)
    if not svc["stopped"]:
        return {"gate": "off", "client": "", "warning": ""}
    shutil.rmtree(os.path.join(paths["base"], "apps-auth"), ignore_errors=True)
    try:
        gone = _keycloak(v, secrets, admin, lambda kc, realm: remove_retired_client(kc, realm, CLIENT_ID))
        return {"gate": "removed", "client": "removed" if gone else "", "warning": ""}
    except ValidationError as e:
        return {"gate": "removed", "client": "", "warning": str(e)}
