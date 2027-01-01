# static/setup-site

The stylesheet, script and drawings of web-guided setup's temporary site (manual 1.3.6). The drawings are fabric's own, not
OS screenshots (2.1.8.47). Installed at `fabric/lib/setup-site/`, with `templates/setup-site/`. All but the `dns-*.svg`
pictures are also the look of the info site and the manual (manual 1.4.2.7, 1.4.2.NEW-hosted-pages): the package copies them to
`fabric/jinja/nginx/www/shared/` too, and nginx serves them at `/shared/`.

| File | What |
|---|---|
| `theme.css` | The colours: the theme's 30 names, light and dark (Sandstone). The sign-in page reads it too |
| `favicon.svg` | The browser tab's icon: fabric's symbol, light and dark |
| `site.css` | The look, a phone's width included; it names no colour, they are `theme.css`'s |
| `site.js` | Optional: the live log, reloading on a new phase, Copy buttons, the finish's check, the device's own system opened first (`data-os`); every page works without it |
| `trust-windows.svg`, `trust-macos.svg`, `trust-ubuntu.svg` | Trusting fabric's root, per OS |
| `dns-windows.svg`, `dns-macos.svg`, `dns-ubuntu.svg` | Sending the domain's names to fabric's DNS, per OS |
