# jinja/nginx/www/shared

| File | What |
|---|---|
| `base.html.j2` | The layout the landing and certificate pages and the manual extend (`{% extends "../shared/base.html.j2" %}`, resolved by `jinja_env`'s relative paths): the setup site's look (manual 1.4.2.7, 1.4.2.NEW-hosted-pages); a page that sets `wide` gets a wider column; not rendered on its own |
| `error.html.j2` | What an app's name shows when nginx has no answer from the app, one file per status (`constants.APP_ERRORS`): `/opt/nginx/www/shared/error-<status>.html`, served at the app's `/.fabric/` |
| `theme.css`, `favicon.svg`, `site.css`, `site.js`, `trust-*.svg` (in `static/setup-site/`) | The colours, the tab's icon, the setup site's stylesheet, script and pictures: the look those pages share, copied as is → `/opt/nginx/www/shared/`, served at `/shared/` |
| `style.css` (in `static/nginx/`) | The manual viewer's own rules, copied as is → `/opt/nginx/www/shared/style.css`, served as `/style.css` |
