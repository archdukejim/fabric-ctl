# templates/keycloak/theme

fabric's sign-in page (manual 1.6.3.21): a Keycloak login theme named `fabric`, rendered at each apply by
`fabriclib/keycloak/render_signin_theme.py` and installed at `<base>/keycloak/themes/fabric`
(`fabriclib/deploy/install_keycloak_theme.py`), which the `keycloak` container mounts read-only.

| File | What |
|---|---|
| `theme.properties.j2` | The theme: Keycloak's own page (`keycloak.v2`) with fabric's look and one script, each named with its content's hash → `login/theme.properties` |
| `signin.css.j2` | The look (1.4.2.NEW-hosted-pages), in the colours of the web server's `/shared/theme.css` → `login/resources/css/signin.css`; a copy of `static/setup-site/theme.css` beside it stands in when that one does not answer |
| `long-name.js.j2` | The script, rendered with the site's sign-in suffixes and AD domain: `<name>@<one of them>` is sent as `<name>` → `login/resources/js/long-name.js` |
