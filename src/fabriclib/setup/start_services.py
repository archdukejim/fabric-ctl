import os
import subprocess
import time

from fabriclib.backup.load_directory_dump import load_directory_dump
from fabriclib.backup.load_signin_dump import load_signin_dump
from fabriclib.ipam.move_lan_subnet import move_lan_subnet
from fabriclib.common.systemctl_up import systemctl_up
from fabriclib.common.console import info, ok, warn
from fabriclib.common.errors import ValidationError
from fabriclib.deploy.apply_deployment import apply_deployment
from fabriclib.directory.ensure_default_device_roles import ensure_default_device_roles
from fabriclib.common.jinja_env import jinja_env
from fabriclib.dns.ad_zone.errors import NotAllPublished
from fabriclib.dns.ad_zone.publish_ad_zone import publish_ad_zone
from fabriclib.dns_filter.resolver_tls_pending import resolver_tls_pending
from fabriclib.logs.deploy_fluentbit import deploy_fluentbit
from fabriclib.federation.common.is_root_site import is_root_site
from fabriclib.ipam.move_subnets_to_plan import move_subnets_to_plan
from fabriclib.keycloak.install_sso_keytab import install_sso_keytab
from fabriclib.own_db.settle_own_db import settle_own_db
from fabriclib.samba.converge_domain import converge_domain
from fabriclib.samba.allow_rodc_cache import allow_rodc_cache
from fabriclib.samba.finish_join import finish_join
from fabriclib.samba.write_bind_dlz import write_bind_dlz
from fabriclib.secrets.save_secrets import save_secrets
from fabriclib.setup.ask_site_number import ask_site_number
from fabriclib.setup.errors import SetupError
from fabriclib.setup.service_order import ORDER
from fabriclib.setup.ensure_db_rotation import align_postgres_roles
from fabriclib.setup.start_unit import start_unit



def run(ctx):
    """Purpose: start the stack in dependency order (ORDER), converge the domain (and at the root site make fabric's
             default device roles), configure Keycloak, then fabric-agent and the web UI, and activate fabric.target.
    Inputs:  ctx — SetupContext: vars install_keycloak, install_webui, install_fluentbit, install_kea,
             install_freeradius, install_resolver, federation_endpoint; restart_services (units to
             restart); target_dir (lib/keycloak_bootstrap.py), vars_file, secrets_file, config_dir.
    Returns: None. fabric.target enabled and started; the deploy rendered again when the DNS
             filter's certificate arrived after it (DoT and DoH, 1.12.2.16); Fluent Bit's files written when it is on
             (a fresh install's deploy leaves them until the root CA is made, fluentbit_pending); every enabled unit
             running and its container healthy; the domain converged; the site's number asked once (ask_site_number);
             0.7's DHCP subnets moved into the address plan
             (1.10.4.15); Keycloak given the DC's Kerberos keytab;
             Keycloak configured (up to 6 tries, 15 s apart); fabric-agent and fabric-web running when the web UI is
             on; fabric-federation running when federation_endpoint is on. Once Keycloak's password is OpenBao's,
             Postgres's roles are made to match fabric's secrets before Keycloak starts (a reinstall's fresh data
             folder, 2.1.7.4). After an online bundle's restore (1.3.7.6), the domain's copy is loaded before the DC
             starts and Keycloak's database once Postgres runs; then fabric's own database is there (1.9.8.16).
    Fails:   SetupError when a container is not healthy (start_unit), the domain cannot be converged, the default
             device roles cannot be made, a CA file Fluent Bit needs is missing, or Keycloak configuration still fails
             after 6 tries; CalledProcessError from systemctl.
    Feeds:   setup step `start`, run by run_setup via STEPS."""
    v, lib = ctx.vars, os.path.join(ctx.target_dir, "lib")
    # fabric.target groups every unit: systemctl start|stop|restart fabric.target
    subprocess.run(["systemctl", "enable", "fabric.target"], check=True, capture_output=True)
    if resolver_tls_pending(v):          # the certificates step ran after the deploy: render again (1.12.2.16)
        ctx.restart_services.update(apply_deployment(start_services=False) or ())
        ok("DNS filter: DNS-over-TLS and DNS-over-HTTPS for clients, with the DNS name's certificate")
    if v.get("install_fluentbit"):      # a fresh install's deploy left it: the root CA came at the PKI step after it
        try:
            if deploy_fluentbit(v, ctx.secrets or {}, jinja_env(os.path.join(ctx.target_dir, "jinja"))):
                ctx.restart_services.add("fluentbit")
                ok("Fluent Bit: its configuration and the CA certificates that verify its destinations")
        except ValidationError as e:
            raise SetupError(str(e))
    for unit, container, flag in ORDER:
        if flag and not v.get(flag):
            continue
        info(f"{unit}…")
        try:
            if unit == "samba" and load_directory_dump(ctx.deploy_base, ctx.config_dir):
                ok("samba: the domain from the backup bundle, its backup marks removed (1.3.7.6)")
        except ValidationError as e:
            raise SetupError(str(e))
        ok(f"{unit}: {start_unit(unit, container, unit in ctx.restart_services)}")
        if unit == "postgres" and align_postgres_roles(ctx.secrets):
            ok("postgres: Keycloak's role and password as fabric's secrets hold them (2.1.7.4)")
        try:
            if unit == "postgres" and load_signin_dump(ctx.config_dir):
                ok("postgres: Keycloak's database from the backup bundle (1.3.7.6)")
            for line in settle_own_db(v, ctx.config_dir) if unit == "postgres" else ():
                ok(f"postgres: {line}")
        except ValidationError as e:
            raise SetupError(str(e))

    try:
        done = converge_domain(v, os.path.join(ctx.config_dir, "federation.yaml"), ctx.secrets)
    except ValidationError as e:
        raise SetupError(str(e))
    ok(f"directory {v['ad_domain']}: " + (f"{len(done)} change(s)" if done else "as wanted"))
    for line in ask_site_number(v, ctx.secrets, ctx.non_interactive):     # once: the site's number (2.1.10.16)
        info(line)
    for line in move_subnets_to_plan(v, ctx.secrets):        # once: 0.7's subnets into the address plan (1.10.4.15)
        info(line)
    try:
        for line in move_lan_subnet(v, ctx.config_dir, ctx.secrets):    # after a restore to another subnet (1.3.7.7)
            info(line)
    except ValidationError as e:
        warn(f"address plan: the old LAN's subnet is not moved yet ({e}); the next setup goes on with it")
    if v.get("install_keycloak") and install_sso_keytab(v):     # Kerberos sign-in's keytab (manual 2.3.6.2.6.2)
        ok(f"keycloak: {start_unit('keycloak', 'keycloak', True)} (Kerberos sign-in keytab)")
    if (ctx.secrets or {}).get("ad_join"):        # a site whose DC just joined: its join account goes (1.9.8.4)
        try:
            cached = allow_rodc_cache(v)              # while the join account still exists (2.1.6.52)
            if cached:
                ok(cached)
            ok(finish_join(v, ctx.secrets))
            save_secrets({"ad_join": None}, ctx.secrets_file)
            ctx.secrets = None
        except ValidationError as e:
            raise SetupError(str(e))
    try:                                          # same-domain mode: fabric's records into AD's zone (1.4.1.15)
        in_ad = publish_ad_zone(v)
        if in_ad:
            ok(f"the domain's zone {v['domain']}: fabric's records in the directory ({len(in_ad['added'])} added, "
               f"{len(in_ad['changed'])} changed, {len(in_ad['removed'])} removed, {in_ad['same']} as they were)")
    except NotAllPublished as e:                  # the rest is published: said, and setup goes on
        warn(str(e))
    except ValidationError as e:
        raise SetupError(str(e))
    if write_bind_dlz(v):                         # the first provisioning: BIND now serves the AD zone
        ok(f"bind9: {start_unit('bind9', 'bind9', True)} (the AD zone through DLZ)")
    if is_root_site(os.path.join(ctx.config_dir, "federation.yaml")):    # the root site: fabric's defaults
        try:
            added = ensure_default_device_roles(v, ctx.secrets, ctx.path("fabric", "config", ".default-device-roles"))
        except ValidationError as e:
            raise SetupError(str(e))
        if added:
            ok("default device roles: " + ", ".join(added))

    if v.get("install_keycloak"):
        for attempt in range(6):
            res = subprocess.run(["python3", os.path.join(lib, "keycloak_bootstrap.py"),
                                  "--vars", ctx.vars_file, "--secrets", ctx.secrets_file],
                                 capture_output=True, text=True)
            if res.returncode == 0:
                break
            time.sleep(15)
        else:
            raise SetupError(f"Keycloak configuration failed:\n{res.stdout}{res.stderr}")
        ok("Keycloak configured (realm, the domain's people"
           + (", web UI client, sign-in flows)" if v.get("install_webui") else ")"))

    if v.get("install_webui"):
        systemctl_up(["fabric-agent"], enable=True, capture=True)
        if "fabric-agent" in ctx.restart_services:
            systemctl_up(["fabric-agent"], restart=True)
        ok(f"fabric-agent: {'restarted' if 'fabric-agent' in ctx.restart_services else 'running'}")
        ok(f"fabric-web: {start_unit('fabric-web', 'fabric-web', 'fabric-web' in ctx.restart_services)}")

    if v.get("federation_endpoint"):
        systemctl_up(["fabric-federation"], enable=True, capture=True)
        if "fabric-federation" in ctx.restart_services:
            systemctl_up(["fabric-federation"], restart=True)
        ok(f"fabric-federation: {'restarted' if 'fabric-federation' in ctx.restart_services else 'running'}")

    # Everything is up: activate the target now (it is enabled for boot), so
    # `fabricctl stop|restart` / `systemctl ... fabric.target` reach every unit.
    systemctl_up(["fabric.target"], capture=True)
    ok("fabric.target active (systemctl status fabric.target)")
