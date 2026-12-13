from urllib.parse import quote

from fabriclib.proxy.nginx_statements import nginx_statements


def _proxy_lines(app):
    """Purpose: fabric's directives for a location that proxies to the app: the upstream, the headers the app is given
             (the person's name and e-mail from the sign-in, never ones the browser sent), a 5 s connect (a stopped
             app answers in seconds), WebSockets and the upstream's certificate check (manual 1.8.10.5).
    Inputs:  app — normalize_proxied_apps' entry.
    Returns: list of nginx statements, each ended by `;`.
    Fails:   never.
    Feeds:   render_app_conf."""
    lines = ["proxy_pass $app_upstream;", "proxy_connect_timeout 5s;", "proxy_http_version 1.1;",
             "proxy_set_header Host $host;", "proxy_set_header X-Real-IP $remote_addr;",
             "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
             "proxy_set_header X-Forwarded-Proto https;", "proxy_set_header X-Forwarded-Host $host;"]
    if app["sign_in"]:
        lines += ["proxy_set_header X-Auth-Request-User $app_user;",
                  "proxy_set_header X-Auth-Request-Email $app_email;"]
    else:                                   # an empty value drops the header: one the browser sent never reaches it
        lines += ['proxy_set_header X-Auth-Request-User "";', 'proxy_set_header X-Auth-Request-Email "";']
    if app["websockets"]:
        lines += ["proxy_set_header Upgrade $http_upgrade;", "proxy_set_header Connection $fabric_app_connection;",
                  "proxy_read_timeout 3600s;", "proxy_send_timeout 3600s;"]
    else:
        lines += ['proxy_set_header Upgrade "";', 'proxy_set_header Connection "";']
    if app["upstream"]["scheme"] == "https":    # verified against fabric's root and the upstream's own name, never off
        lines += ["proxy_ssl_verify on;",
                  f"proxy_ssl_trusted_certificate /etc/nginx/certs/apps/{app['name']}/root_ca.crt;",
                  f"proxy_ssl_name {app['upstream']['host']};", "proxy_ssl_server_name on;"]
    return lines


def _kept(inject, block):
    """Purpose: fabric's directives for one of the custom section's locations, less those the location sets itself:
             a single-valued one it sets (nginx refuses one set twice), and a header it sets (proxy_set_header of the
             same name). The sign-in's headers are never the custom section's (check_custom_section).
    Inputs:  inject — _proxy_lines' list; block — the location's statements.
    Returns: list of the lines to keep.
    Fails:   never.
    Feeds:   _write."""
    names = {st["name"].lower() for st in block}
    headers = {st["args"][0].lower() for st in block if st["name"].lower() == "proxy_set_header" and st["args"]}
    kept = []
    for line in inject:
        words = line.rstrip(";").split()
        if words[0] == "proxy_set_header":
            if words[1].lower() not in headers:
                kept.append(line)
        elif words[0] not in names:
            kept.append(line)
    return kept


def _write(stmts, depth, inject):
    """Purpose: write checked statements back as nginx text, each location given fabric's directives first.
    Inputs:  stmts — nginx_statements' list; depth — the indent level; inject — the lines each location starts with.
    Returns: str.
    Fails:   never.
    Feeds:   render_app_conf."""
    pad, out = "    " * depth, []
    for st in stmts:
        head = " ".join(st["raw"])
        if st["block"] is None:
            out.append(f"{pad}{head};")
            continue
        out.append(f"{pad}{head} {{")
        if st["name"].lower() == "location":
            out += [f"{pad}    {line}" for line in _kept(inject, st["block"])]
        body = _write(st["block"], depth + 1, inject)
        if body:
            out.append(body)
        out.append(f"{pad}}}")
    return "\n".join(out)


def render_app_conf(jinja_env, app, domain):
    """Purpose: one proxied app's nginx file (manual 1.8.10.6): its rate-limit zone, port 80 to HTTPS, and its 443
             server with the sign-in gate when required, location / to the app, and its custom section (1.8.10.7),
             whose every location is given fabric's own directives first, so it proxies to the app and passes only
             the headers fabric sets.
    Inputs:  jinja_env — fabric's template environment (common/jinja_env); app — normalize_proxied_apps' entry (its
             custom section already checked); domain — the site's domain.
    Returns: the file's text.
    Fails:   jinja2 errors (a template bug).
    Feeds:   proxy/write_app_files."""
    lines = _proxy_lines(app)
    custom = _write(nginx_statements(app["custom"]), 1, lines) if app.get("custom") else ""
    groups = ",".join(quote(g, safe="") for g in app.get("sign_in_groups") or [])
    return jinja_env.get_template("nginx/app.conf.j2").render(
        app=app, fqdn=f"{app['name']}.{domain}", zone="app_" + app["name"].replace("-", "_"), proxy_lines=lines,
        custom=custom, groups_query=f"?allowed_groups={groups}" if groups else "")
