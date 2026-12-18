# tests/proxy

Proxied apps (manual 1.8.10), run by the `deploy` suite: the checks, the files, the fallback, with no container.
nginx's own test of the apps' files runs in `tests/nginx_check.sh`; the whole Apply on a real install in the sandbox.

| File | What |
|---|---|
| `check_custom_section_test.py` | A custom section: the allow-list, each directive never accepted, text nginx reads differently (1.8.10.7) |
| `normalize_proxied_apps_test.py` | `proxied_apps`: defaults, and each refusal naming the app: names, upstreams, sizes, groups (1.8.10.5) |
| `check_apps_subnet_test.py` | `other_apps_subnet` and `ip_nginx_apps` against fabric's network, the host, DHCP and the plan (1.8.10.4) |
| `render_app_conf_test.py` | One app's file: HTTPS, the gate, the headers, the custom section's locations, Domain Users by default, the placeholder without Keycloak; one file per enabled app (1.8.10.6, 1.8.10.9) |
| `app_states_test.py` | Each app's state: served, failed, not applied, disabled, waiting for Keycloak (1.8.10.13) |
| `prestart_apps_test.py` | Before nginx starts: apps.d, the last good set, or none; the record of what failed (1.8.10.11) |
| `probe_apps_test.py` | The probe after a reload against real HTTP and TLS servers (1.8.10.10) |
| `ensure_apps_network_test.py` | The `other_apps` network made, refused when not fabric's, removed only when no container of the owner's is on it (1.8.10.4) |
| `remove_app_certs_test.py` | The certificates of apps no longer served, revoked and removed (1.8.10.8) |
| `nginx_apps_check.py` | Run by `tests/nginx_check.sh` against fabric's nginx image: the test of a set of apps' files, good and broken, and the start's fallback to the last good set and to none (1.8.10.10, 1.8.10.11) |
| `run_apps_command_test.py` | `fabricctl apps`: each subcommand done and refused, with save_app and remove_app on a settings dict (4.8.10.3) |
| `apps_overview_test.py` | The Proxied apps page's read: each app with its settings and file, an app with no file read as empty, never failing (1.8.10.12) |
| `sync_apps_gate_test.py` | The sign-in gate at an Apply: wanted or not, its files, Keycloak's client and the unit stood in for; each refusal and the warning (1.8.10.9) |
