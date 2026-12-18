import datetime
import os
import subprocess
import time

from fabriclib.common.copy_if_changed import copy_if_changed
from fabriclib.common.errors import ValidationError
from fabriclib.common.paths import DEPLOY_BASE_DIR, SECRETS_FILE, VARS_FILE
from fabriclib.common.vars_lock import vars_lock
from fabriclib.common.write_audit import write_audit
from fabriclib.deploy.deploy_paths import deploy_paths
from fabriclib.deploy.install_nginx_config import install_nginx_config
from fabriclib.deploy.render_deployment import render_deployment
from fabriclib.dns.apply_dns import apply_dns
from fabriclib.proxy.copy_apps_set import copy_apps_set
from fabriclib.proxy.ensure_apps_network import ensure_apps_network
from fabriclib.proxy.load_apps_state import load_apps_state
from fabriclib.proxy.probe_apps import probe_apps
from fabriclib.proxy.remove_app_certs import remove_app_certs
from fabriclib.proxy.remove_apps_network import remove_apps_network
from fabriclib.proxy.save_apps_state import save_apps_state
from fabriclib.proxy.sync_apps_gate import sync_apps_gate
from fabriclib.proxy.test_nginx_config import test_nginx_config
from fabriclib.proxy.write_app_files import write_app_files
from fabriclib.setup.context import SetupContext
from fabriclib.setup.renew_service_certs import renew_service_certs

WAIT = 10          # seconds nginx is given to take a reload before the probe's answer counts


def _texts(folder):
    """Purpose: the apps' files of a folder, by app name.
    Inputs:  folder — a set's folder (it may not exist).
    Returns: {name: text}.
    Fails:   OSError reading a file.
    Feeds:   apply_apps."""
    if not os.path.isdir(folder):
        return {}
    return {f[:-5]: open(os.path.join(folder, f)).read() for f in sorted(os.listdir(folder)) if f.endswith(".conf")}


def _nginx_running():
    """Purpose: whether fabric's nginx is running (a reload means something only then).
    Inputs:  none.
    Returns: bool.
    Fails:   never.
    Feeds:   apply_apps."""
    return subprocess.run(["systemctl", "is-active", "--quiet", "nginx"]).returncode == 0


def _reload_and_probe(v, base, names, probe):
    """Purpose: make nginx read its new files (HUP: a refusal keeps its running configuration) and probe it until it
             answers as wanted or WAIT seconds pass (old workers may still answer for a moment).
    Inputs:  v — the settings; base — the deploy base; names — the apps to probe; probe — probe_apps.
    Returns: probe_apps' last answer.
    Fails:   never.
    Feeds:   apply_apps."""
    subprocess.run(["docker", "kill", "--signal", "HUP", "nginx"], capture_output=True)
    deadline = time.monotonic() + WAIT
    while True:
        time.sleep(1)
        got = probe(v, base, names)
        if (not got["fabric"] and not any(got["apps"].values())) or time.monotonic() > deadline:
            return got


def _fail(state, who, msg, failed=None):
    """Purpose: end a failed apply: the record says so (and which apps failed), the audit too.
    Inputs:  state — the record (load_apps_state); who — (actor, source, when); msg — why; failed — {name: why} or
             None to keep the record's.
    Returns: never.
    Fails:   ValidationError(msg), always.
    Feeds:   apply_apps."""
    actor, source, now = who
    state.update(apply={"when": now, "who": actor, "ok": False, "message": msg})
    if failed is not None:
        state["failed"] = failed
    save_apps_state(state)
    write_audit(actor, "APPLY_APPS", f"failed: {msg}", source)
    raise ValidationError(msg)


def apply_apps(actor, source="web", probe=probe_apps, gate=sync_apps_gate):
    """Purpose: the proxied apps' Apply (manual 1.8.10.10): render everything as an apply does, then, for nginx alone:
             the `other_apps` network while an app is set, each app's certificate, the candidate files (apps.next)
             tested by nginx itself, swapped in and reloaded, then probed; a probe that fails puts the last good set
             back (1.8.10.11). The sign-in gate (1.8.10.9) is brought up, with Keycloak's client, before nginx is
             given an app that asks it, and taken away only once nginx no longer does. Then the apps' names in DNS
             (apply_dns). Nothing else is installed or restarted.
    Inputs:  actor — who asked (audit); source — "web" or "cli"; probe — probe_apps; gate — sync_apps_gate (tests).
             Holds vars_lock for nginx's part; sets the paths' env as apply_dns does.
    Returns: {"apps": [names served], "changed": [names whose file changed], "removed_certs": [names],
             "cert_errors": {name: why}, "network": ensure_apps_network's or remove_apps_network's answer,
             "gate": sync_apps_gate's answer, "dns": apply_dns' answer}.
    Fails:   ValidationError, saying which app and why, with nothing of nginx's changed: the render's refusals
             (settings: normalize_proxied_apps), the network (ensure_apps_network), a certificate not issued, the
             sign-in gate not up or its client not taken by Keycloak (sync_apps_gate), nginx's own test (the
             candidates kept in apps.failed). ValidationError after the swap: a probe that failed, the last good set
             back in place and reloaded. An APPLY_APPS audit entry either way; the record
             (load_apps_state) says what nginx runs.
    Feeds:   agent/post_pending (the apps page's finish), proxy/run_apps_command (`fabricctl apps apply`)."""
    os.environ.update({"CUSTOM_VARS_PATH": VARS_FILE, "SECRETS_FILE_OVERRIDE": SECRETS_FILE,
                       "DEPLOY_BASE_DIR": DEPLOY_BASE_DIR})
    now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    state = load_apps_state()
    fail = lambda msg, failed=None: _fail(state, (actor, source, now), msg, failed)     # noqa: E731

    with vars_lock():
        paths = deploy_paths()
        base = paths["base"]
        cfg = os.path.join(base, "nginx", "config")
        try:
            p = render_deployment(paths)
        except ValidationError as e:
            fail(str(e))
        v, jinja_env, units = p["final_vars"], p["jinja_env"], p["units"]
        apps = [a for a in v.get("proxied_apps") or [] if a.get("enabled")]
        names = [a["name"] for a in apps]
        install_nginx_config(paths, v)              # the apps' include, once (1.8.10.6)
        copy_if_changed(os.path.join(paths["render"], "nginx", "docker-compose.yml"),
                                  os.path.join(base, "nginx", "docker-compose.yml"), 0o644)
        network = None
        if apps:
            try:
                network = ensure_apps_network(v)
            except ValidationError as e:
                fail(str(e))
            if renew_service_certs(SetupContext(deploy_base=base)) != 0:    # each new name's certificate (1.8.10.8)
                fail("an app's certificate could not be issued (see `sudo fabricctl status`); nothing of the apps "
                     "was changed")
        gated = None
        if v.get("install_apps_auth"):              # the gate answers before nginx sends an app's sign-in to it
            try:
                gated = gate(paths, v, p["secrets"], jinja_env, units)
            except ValidationError as e:
                fail(f"{e}; nothing of the apps was changed")
        nxt = os.path.join(cfg, "apps.next")
        live = _texts(os.path.join(cfg, "apps.d"))
        written = write_app_files(jinja_env, apps, str(v.get("domain") or ""), nxt,
                                  bool(v.get("install_apps_auth")))     # no gate: sign-in apps are placeholders
        changed = sorted(n for n in set(written) | set(live) if written.get(n) != live.get(n))
        try:
            test_nginx_config(v, base, nxt)
        except ValidationError as e:
            copy_apps_set(nxt, os.path.join(cfg, "apps.failed"))
            fail(f"{e}; nothing was changed")
        copy_apps_set(nxt, os.path.join(cfg, "apps.d"))
        copy_apps_set(nxt, os.path.join(cfg, "apps.run"))
        probed = [n for n in changed if n in written]
        if _nginx_running():
            got = _reload_and_probe(v, base, probed, probe)
            bad = {n: why for n, why in got["apps"].items() if why}
            if got["fabric"] or bad:
                copy_apps_set(nxt, os.path.join(cfg, "apps.failed"))
                good = os.path.join(cfg, "apps.good")
                copy_apps_set(good if os.path.isdir(good) else None, os.path.join(cfg, "apps.d"))
                copy_apps_set(good if os.path.isdir(good) else None, os.path.join(cfg, "apps.run"))
                subprocess.run(["docker", "kill", "--signal", "HUP", "nginx"], capture_output=True)
                state["running"] = "apps.good"
                why = got["fabric"] or "; ".join(f"{n}: {w}" for n, w in sorted(bad.items()))
                fail(f"nginx did not serve the new set, so the last one that worked is back: {why}", bad)
        copy_apps_set(os.path.join(cfg, "apps.d"), os.path.join(cfg, "apps.good"))
        certs = remove_app_certs(v, base, set(names), actor, source)
        if gated is None:                           # no app asks the gate any more: it goes, and its client
            gated = gate(paths, v, p["secrets"], jinja_env, units)
        if not apps:
            network = remove_apps_network()
        state.update(running="apps.d", why="", failed={},
                     apply={"when": now, "who": actor, "ok": True, "message": f"{len(names)} app(s) served"})
        save_apps_state(state)
    write_audit(actor, "APPLY_APPS", f"apps={','.join(names) or '-'} changed={','.join(changed) or '-'}", source)
    dns = apply_dns(actor, source)                  # the apps' names (1.8.10.17), after nginx serves them
    return {"apps": names, "changed": changed, "removed_certs": certs["removed"], "cert_errors": certs["errors"],
            "network": network, "gate": gated, "dns": dns}
