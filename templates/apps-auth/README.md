# templates/apps-auth

The proxied apps' sign-in gate (manual 1.8.10.9): oauth2-proxy, a unit of its own (`fabric-apps-auth`), installed
while an app requires sign-in (`install_apps_auth`) and removed with the last one.

| File | What |
|---|---|
| `docker-compose.yml.j2` | oauth2-proxy (pinned digest, no capabilities, read-only, its memory limit in the budget) on fabric_net; its configuration, secrets and the fabric root CA mounted from `<deploy base>/apps-auth` |
| `error.html.j2` | The gate's error page in fabric's look (1.4.2.NEW-hosted-pages) → `templates/error.html` |
| `oauth2-proxy.cfg.j2` | The gate's settings: Keycloak's endpoints (no discovery), the `fabric-apps` client, groups from the ID token, each app's callback from its own name, cookies per app |
