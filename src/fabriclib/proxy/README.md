# fabriclib/proxy

Proxied apps (manual [1.8.10](../../../docs/volume_1_description_and_architecture/1.8.10-proxied-apps.md)): the
owner's own web apps, in containers they run themselves, served by fabric's nginx at names of the site's zone, with
fabric's certificates and, if wanted, Keycloak's sign-in in front. One file per app, checked by nginx itself before
it is used, and a last good set to fall back on.

| File | What |
|---|---|
| `constants.py` | An app's defaults, fabric's own container names, and what a custom section may hold (1.8.10.5, 1.8.10.7) |
| `nginx_statements.py` | nginx configuration text read into statements and blocks, as nginx reads it (quotes, braces, comments) |
| `check_custom_section.py` | An app's custom nginx section checked: the allow-list, the directives never accepted, with the line (1.8.10.7) |
| `app_name_refused.py` | What an app's name collides with: the host's, fabric's own names and its services', another app's (1.2.13) |
| `upstream_refused.py` | Why an app's upstream is refused: fabric's containers, fabric_net, the host's own addresses, loopback (1.8.10.5) |
| `check_apps_subnet.py` | The `other_apps` network's claims: its subnet against fabric_net, the host's networks, DHCP, the plan; nginx's address in it (1.8.10.4) |
| `normalize_proxied_apps.py` | The setting `proxied_apps` checked, each app's defaults filled (1.8.10.5) |
| `render_app_conf.py` | One app's nginx file: port 80 to HTTPS, its 443 server, the sign-in gate, its custom section with fabric's directives in each location (1.8.10.6) |
| `write_app_files.py` | A set of apps' files written, one per enabled app |
| `copy_apps_set.py` | One folder of apps' files made to hold exactly another's (apps.d, apps.run, apps.good, apps.failed) |
| `test_nginx_config.py` | nginx's own test of the whole configuration with a set of apps' files, in a throwaway container (1.8.10.10) |
| `probe_apps.py` | After a reload: /health and each changed app's name over TLS, verified against fabric's root (1.8.10.10) |
| `ensure_apps_network.py` | The `other_apps` Docker network made, nginx on it (1.8.10.4) |
| `remove_apps_network.py` | The `other_apps` network taken away once no app is set, or at uninstall, unless the owner's containers are on it |
| `remove_app_certs.py` | The certificates of apps no longer served, revoked and removed (1.8.10.8) |
| `load_apps_state.py` | The record of what nginx was given and which apps failed (1.8.10.11) |
| `save_apps_state.py` | That record kept |
| `prestart_apps.py` | Before nginx starts: apps.d, else the last good set, else none, each tested first (1.8.10.11) |
| `apply_apps.py` | The apps' Apply: network, certificates, candidate files tested, swapped, reloaded and probed, the last good set back on a failure (1.8.10.10) |
| `save_app.py` | An app added or changed (renamed too) in the settings, checked with the others, never beside an admin's own record of its name |
| `remove_app.py` | An app taken out of the settings; the next Apply removes its file, name and certificate |
| `app_states.py` | Each app and its state: up, down, served, failed (with why), disabled, not applied (1.8.10.13) |
| `run_apps_command.py` | `fabricctl apps`: list, add, set, enable, disable, remove, apply and prestart (4.8.10.3) |
| `apps_overview.py` | The Proxied apps page's read: each app's settings, state and nginx file, what nginx runs, the last Apply (1.8.10.12) |
| `gate_wanted.py` | Whether the sign-in gate is wanted: an enabled app requires sign-in (1.8.10.9) |
| `write_gate_files.py` | The sign-in gate's files: its settings, its secrets (root 0600) and fabric's root CA (1.8.10.9) |
| `sync_apps_gate.py` | The sign-in gate at an apps Apply: installed, its Keycloak client converged and started while wanted; removed after (1.8.10.9) |
