import os
import shutil

from fabriclib.common.errors import ValidationError
from fabriclib.dns.file_zones import file_zones
from fabriclib.dns.rfc2136_settings import rfc2136_settings
from fabriclib.dns.split.split_answers import split_answers
from fabriclib.keycloak.render_signin_theme import render_signin_theme
from fabriclib.proxy.constants import APP_ERRORS
from fabriclib.theme.site_theme_files import read_site_theme_copy, site_theme_files

BIND_CONFIG = ("named.conf", "named.conf.acl", "named.conf.logs", "named.conf.options", "named.conf.tls",
               "named.conf.zones", "named.conf.keys", "rndc.key")
CERT_SCRIPTS = ("certs", "firefox-ubuntu", "chrome-ubuntu", "all-ubuntu", "python-ubuntu")


def _render(jinja_env, out, src, dest, context, **extra):
    """Purpose: render one template to <out>/<dest>.
    Inputs:  jinja_env; out — the render folder; src — template path under jinja/; dest — relative output path;
             context — the render context; extra — more variables for this template only.
    Returns: None.
    Fails:   ValidationError naming the template when it does not render; OSError writing.
    Feeds:   render_templates."""
    path = os.path.join(out, dest)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    try:
        text = jinja_env.get_template(src).render(**context, **extra)
    except Exception as e:                  # any template error: say which template
        raise ValidationError(f"rendering {src}: {e}")
    with open(path, "w") as f:
        f.write(text)


def render_templates(paths, jinja_env, context, final_vars, secrets, tsig_keys, units, reverse):
    """Purpose: render every configuration file of this install into the render folder (nothing is installed yet).
    Inputs:  paths — deploy_paths(); jinja_env; context — the full render context (settings, secrets, link vars,
             federation_links, reverse_zone_names); final_vars — rendered settings; secrets — for the RFC2136
             files; tsig_keys — normalized keys; units — service_units(); reverse — reverse_zones(final_vars).
    Returns: None. <render>/: nginx (config, web pages, certificate install scripts, static assets, the
             apps' error pages), each enabled unit's compose file and systemd wrapper, bind9 config
             and zones (forward and reverse; a VLAN's own answers in its views and RPZ, 2.1.4.16),
             Keycloak's sign-in page (render_signin_theme),
             the web UI config and fabric-agent unit, the federation endpoint unit, OpenBao's config, Step-CA's
             certificate templates, an rfc2136.ini per TSIG key.
    Fails:   ValidationError when a template does not render; OSError copying the static files.
    Feeds:   apply_deployment."""
    out, jinja = paths["render"], paths["jinja"]

    def render(src, dest, **extra):
        _render(jinja_env, out, src, dest, context, **extra)

    for page in ("nginx/nginx.conf", "nginx/www/certs/index.html", "nginx/www/landing/index.html",
                 "nginx/www/manual/index.html", "nginx/www/certs/join-linux.sh"):
        render(f"{page}.j2", page)
    os.makedirs(os.path.join(out, "nginx/www/shared"), exist_ok=True)
    shared = os.path.join(jinja, "nginx/www/shared")    # the pages' own files: the manual's style.css, and the
    for name in sorted(os.listdir(shared)):               # setup site's look the others share (1.4.2.7)
        if not name.endswith(".j2") and name != "README.md":
            shutil.copy(os.path.join(shared, name), os.path.join(out, "nginx/www/shared", name))
    site_theme = read_site_theme_copy(paths["config"])          # the site's own colours over the shipped (1.8.6.16)
    for name, text in (site_theme_files(site_theme) if site_theme else {}).items():
        with open(os.path.join(out, "nginx/www/shared", name), "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    for status, (heading, explanation) in APP_ERRORS.items():      # an app's name with no answer from the app
        render("nginx/www/shared/error.html.j2", f"nginx/www/shared/error-{status}.html", status=status,
               heading=heading, explanation=explanation)
    for asset in ("marked.min.js", "mermaid.min.js"):
        shutil.copy(os.path.join(jinja, "nginx/www/manual", asset), os.path.join(out, "nginx/www/manual", asset))
    domain_file = context.get("domain_file", "example_com")
    for script in CERT_SCRIPTS:
        render(f"nginx/www/certs/install-{script}.sh.j2",
               f"nginx/www/certs/install-{script.replace('-ubuntu', '')}-{domain_file}.sh")

    for u in units:
        if u["enabled"]:
            render(f"{u['folder']}/docker-compose.yml.j2", f"{u['folder']}/docker-compose.yml")
            render("systemd/wrapper.service.j2", f"systemd/{u['service']}.service", item=u)
    if final_vars.get("install_keycloak"):
        render_signin_theme(jinja_env, out, final_vars)        # fabric's sign-in page: the long name (1.6.3.21)

    split = split_answers(final_vars)          # the networks with answers of their own: BIND's views (2.1.4.18)
    rpzs = split["views"] + ([split["rest"]] if split["rest"] else [])
    for name in BIND_CONFIG:
        render(f"bind9/config/{name}.j2", f"bind9/config/{name}", split_views=split)
    # in same-domain mode the domain's zone is AD's and has no file; each challenge name has one (1.4.1.15)
    for zone, records in file_zones(final_vars, context):
        render("bind9/data/zone.j2", f"bind9/data/db.{zone}", zone_name=zone, zone_records=records)
    for s in rpzs:                              # each network's own answers, an RPZ installed and reloaded as a zone
        render("bind9/data/split.rpz.j2", f"bind9/data/db.{s['rpz']}", split=s)
    data = os.path.join(out, "bind9/data")
    for f in os.listdir(data) if os.path.isdir(data) else []:      # a network's answers all gone: its RPZ with them
        if f.startswith("db.split-") and f.endswith(".rpz") and f[3:] not in {s["rpz"] for s in rpzs}:
            os.remove(os.path.join(data, f))
    for zone, ptrs in reverse["zones"].items():
        render("bind9/data/reverse-zone.j2", f"bind9/data/db.{zone}", reverse_zone_name=zone, ptr_records=ptrs)

    if final_vars.get("install_webui"):
        render("webui/webui.json.j2", "webui/webui.json")
        render("systemd/fabric-agent.service.j2", "systemd/fabric-agent.service")
    if final_vars.get("federation_endpoint"):
        render("systemd/fabric-federation.service.j2", "systemd/fabric-federation.service")
    render("openbao/openbao.hcl.j2", "openbao/config/openbao.hcl")
    render("stepca/leaf.tpl.j2", "stepca/templates/certs/leaf.tpl")
    render("stepca/acme.tpl.j2", "stepca/templates/certs/acme.tpl")
    render("stepca/subca.tpl.j2", "stepca/templates/certs/subca.tpl")

    # RFC2136 client settings, one per TSIG key (the zone's own ACME key too)
    for key in tsig_keys:
        kdir = os.path.join(out, "rfc2136", key["name"])
        os.makedirs(kdir, exist_ok=True)
        with open(os.path.join(kdir, "rfc2136.ini"), "w") as f:
            f.write(rfc2136_settings(final_vars, key, secrets["tsig_secrets"].get(key["name"])))
