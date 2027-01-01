# fabriclib/theme

A theme's colours: fabric's palettes, what follows what, and whether it can be read (manual
[1.8.6](../../../docs/volume_1_description_and_architecture/1.8.6-console-redo.md), 1.8.6.16). And
where a theme is kept: fabric's own database (`../own_db/`, 1.9.8.16).

| File | What |
|---|---|
| `constants.py` | The 30 colours, the nine main ones, the modes, and the 26 pairs read together with the contrast each needs |
| `palettes.py` | The six palettes, and what a palette links differently |
| `colour_maths.py` | A colour read, mixed and measured, as WCAG 2.2 defines contrast |
| `rules.py` | What each colour follows, and the shade it takes |
| `new_theme.py` | A palette as a theme |
| `check_theme.py` | A theme from outside checked: its names, its values (only `#rrggbb`), its name |
| `change_theme.py` | A person's changes, and everything that follows them repainted |
| `contrast_checks.py` | Every pair's contrast, in light and dark |
| `theme_css.py` | A theme as a stylesheet, for the pages fabric's nginx serves |
| `symbol_svg.py` | The browser tab's icon in a theme's symbol colours |
| `read_kept_themes.py`, `save_kept_theme.py`, `forget_theme.py` | A person's theme and the site's in the database |
| `site_theme_files.py` | The stylesheet and icon the served pages read, and the site theme's copy on the host |
| `publish_site_theme.py` | That copy and those files written when the site theme changes |
| `__init__.py` | Empty; makes `theme` a package |
