# fabriclib/deploy

The deploy engine (`fabricctl --apply`, the web UI's Apply, setup's `deploy` step), split out of the old
`lib/deploy.py` (which is now only its entry point). One run renders every template into `/tmp/fabric-render`,
installs what changed and restarts or reloads what is affected.

| File | What |
|---|---|
| `apply_deployment.py` | The engine: the steps below in order; every refusal is an `Error: …` line and exit 1 |
| `deploy_paths.py` | Where it reads and writes, from the environment at call time (deploy base, vars, secrets, link vars) |
| `generate_missing_secrets.py` | fabric's own secrets that do not exist yet, created once |
| `merge_tsig_keys.py` | TSIG keys and ACL policies from the vars, checked; each key's secret kept or generated |
| `merge_radius_clients.py` | 802.1X clients and groups from the vars, checked; each client's shared secret kept, generated or removed |
| `render_vars.py` | `vars.yaml.j2` rendered over the admin's vars and the secrets (the full settings); the RAM minimum |
| `archive_vars.py` | Keep the deployed `vars.yaml` in `archive/` before it is replaced |
| `check_fixed_identity.py` | `site_name`, `org_domain` and `ldap_base_dn` valid and unchanged since install (the markers in `config/`) |
| `check_rendered.py` | The settings checked and BIND's zone-list context set: shared by the apply and the quick zone path (2.1.4.7) |
| `check_settings.py` | DHCP, time, `dns_filter` and Windows-domain settings checked before anything is rendered |
| `check_samba_settings.py` | The Windows domain's settings: the AD domain, NetBIOS names, the whole password policy (2.1.6.11, 2.1.6.13) |
| `check_service_settings.py` | Every service's image and its address in fabric's network, checked before anything starts (gaps of 2.3.1.20.2) |
| `load_link_vars.py` | The landing page's links, rendered into the context (a bad file is reported, never fatal) |
| `running_build.py` | Whether the host's long-running services still run an older build, and the record of the one they run (2.1.1.83) |
| `service_units.py` | fabric's container services and their wrapper units, with which are on |
| `render_templates.py` | Every configuration file into the render folder |
| `render_deployment.py` | The render half of the engine: secrets, the checked settings, every template rendered (shared with DNS' Apply, 2.1.8.24) |
| `install_fabric_tree.py` | fabric itself, the secrets file, vars, link vars, web pages and the manual's docs |
| `install_service_units.py` | Each service's compose file, image build context and systemd wrapper; which to restart or rebuild |
| `install_openbao_config.py` | OpenBao's folders and config |
| `install_keycloak_theme.py` | fabric's sign-in page where Keycloak's container reads it; a change restarts Keycloak (1.6.3.21) |
| `install_nginx_config.py` | nginx's config and `fabric.target` |
| `install_bind9_files.py` | BIND's folders and config; the zones whose records changed |
| `install_webui_files.py` | The web UI's folders and config; fabric-agent's unit |
| `install_stepca_templates.py` | Step-CA's certificate templates |
| `install_timers.py` | fabric's timers (certificate renewal), installed and enabled |
| `install_runtime_dirs.py` | Data folders services write; each TSIG key's `rfc2136.ini` |
| `deploy_optional_parts.py` | Fluent Bit, the DNS filter, chrony, Kea, FreeRADIUS through their own deploy steps |
| `finish_without_start.py` | Setup's ending: start nothing, swap zones safely, build images, return what to restart |
| `restart_changed.py` | Apply's ending: build images, restart and reload what changed, the web UI last |
| `renew_landing_cert.py` | Apply's last step: the landing page's certificate issued again at once when its names changed; the replaced one expires (2.1.4.8, 1.5.1.7) |
| `verify_published_images.py` | Before anything is installed: the signature of every published fabric image this deploy runs (2.1.14.6, 2.1.14.10) |
| `compose_builds.py` | Whether a rendered compose file builds its image or pulls it (published images are pulled) |
| `vars_to_save.py` | The `vars.yaml` an apply installs: the checked settings without what the address plan laid over them for the render (manual 1.10.4.14) |
