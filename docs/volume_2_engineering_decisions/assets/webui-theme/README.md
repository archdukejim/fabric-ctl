# webui-theme: the approved mockup of the new look and the theme builder

Approved by the owner on 2027-01-01 (2.1.8.NEW-hosted-look, 2.1.8.NEW-symbol); the design is 1.8.6.NEW-modern-look and
1.4.2.NEW-hosted-pages, for 0.12.1. It shows the look and the rules; it is not code to ship. It repaints while a colour is
picked by script, which the console does not send (2.1.8.41; the open point of 2.1.8.NEW-hosted-look.2).

| File | What |
|---|---|
| `index.html` | Open it: the console with the theme builder, and under **Site theme** each page fabric serves. The round button at the top right shows it as an administrator or as the helpdesk. Names and figures are samples; nothing is fetched |
| `support.js` | Draws `index.html`'s template; only for the mockup |
| `check.js` | Measures every palette's 26 colour pairs against WCAG 2.2 AA |
| `icons/` | The symbol (on light, on dark, one colour, themed), the tab's icon (`favicon.svg`, `favicon.ico`) and the app icon (SVG, 180, 192 and 512 pixels) |

```bash
node docs/volume_2_engineering_decisions/assets/webui-theme/check.js docs/volume_2_engineering_decisions/assets/webui-theme/index.html
```
