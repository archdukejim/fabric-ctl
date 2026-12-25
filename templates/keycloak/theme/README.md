# templates/keycloak/theme

fabric's sign-in page (manual 1.6.3.21): a Keycloak login theme named `fabric`, rendered at each apply by
`fabriclib/keycloak/render_signin_theme.py` and installed at `<base>/keycloak/themes/fabric`
(`fabriclib/deploy/install_keycloak_theme.py`), which the `keycloak` container mounts read-only.

| File | What |
|---|---|
| `theme.properties.j2` | The theme: Keycloak's own page (`keycloak.v2`) with one script, named with its content's hash → `login/theme.properties` |
| `long-name.js.j2` | The script, rendered with the site's sign-in suffixes and AD domain: `<name>@<one of them>` is sent as `<name>` → `login/resources/js/long-name.js` |
