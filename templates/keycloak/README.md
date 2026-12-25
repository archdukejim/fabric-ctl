# jinja/keycloak

SSO (Keycloak; only with `install_keycloak`, together with postgres/).
Rendered by `deploy.py` into `/opt/keycloak/`; the `keycloak` systemd unit
runs it after `postgres`.

| Path | What |
|---|---|
| `docker-compose.yml.j2` | The `keycloak` container (`fabric/keycloak:local`, `start --optimized`, read-only root): database settings, bootstrap admin, data dir `keycloak_data_dir`, certificates from `/opt/keycloak/certs` → `/opt/keycloak/docker-compose.yml` |
| `theme/theme.properties.j2` | fabric's sign-in page (manual 1.6.3.21): Keycloak's own page, `keycloak.v2`, with one script → `/opt/keycloak/themes/fabric/login/` |
| `theme/long-name.js.j2` | The script: a long name typed at sign-in, `<name>@<suffix>`, is sent as the short name → `login/resources/js/` |
| [`packaging/images/keycloak/`](../../packaging/images/keycloak/) | The pre-built ("optimized") local image on the pinned `image_keycloak` → `/opt/keycloak/build/` (installed as `build/`) |
