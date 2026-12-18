# static/setup-site

The stylesheet, script and drawings of web-guided setup's temporary site (manual 1.3.6). The drawings are fabric's own, not
OS screenshots (2.1.8.47). Installed at `fabric/lib/setup-site/`, with `templates/setup-site/`. `site.css`, `site.js` and
the `trust-*.svg` pictures are also the info site's look (manual 1.4.2.7): the package copies them to
`fabric/jinja/nginx/www/shared/` too, and nginx serves them at `/shared/`.

| File | What |
|---|---|
| `site.css` | The site's look; light and dark; a phone's width |
| `site.js` | Optional: the live log, reloading on a new phase, Copy buttons, the finish's check, the device's own system opened first (`data-os`); every page works without it |
| `trust-windows.svg`, `trust-macos.svg`, `trust-ubuntu.svg` | Trusting fabric's root, per OS |
| `dns-windows.svg`, `dns-macos.svg`, `dns-ubuntu.svg` | Sending the domain's names to fabric's DNS, per OS |
