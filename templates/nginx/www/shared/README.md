# jinja/nginx/www/shared

| File | What |
|---|---|
| `base.html.j2` | The layout the landing and certificate pages extend (`{% extends "../shared/base.html.j2" %}`, resolved by `jinja_env`'s relative paths): the setup site's finish-page look (manual 1.4.2.7); not rendered on its own |
| `site.css`, `site.js`, `trust-*.svg` (in `static/setup-site/`) | The setup site's stylesheet, script and pictures, the look those pages share, copied as is → `/opt/nginx/www/shared/`, served at `/shared/` |
| `style.css` (in `static/nginx/`) | The manual viewer's stylesheet (its own layout, `manual/layout.html.j2`), copied as is → `/opt/nginx/www/shared/style.css`, served as `/style.css` |
