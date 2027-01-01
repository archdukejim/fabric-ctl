# tests/webui

| File | What |
|---|---|
| `test_container.py` | The web UI container against a mock Keycloak (real RS256 tokens) and the real fabric-agent: sign-in gates, sessions and token renewal, CSRF, the DNS, Step-CA, TSIG and OpenBao pages (step-up for vault changes); the Kea, DNS filter and FreeRADIUS forms saved to the real vars.yaml and secrets with each refusal named and nothing saved (the apply checked to fail here, so nothing is deployed and the host firewall is never touched); the agent's DHCP, DNS filter, 802.1X, vault and images routes; RBAC in pages and in the agent, isolation |
| `test_devserver.py` | The dev preview (the production routes over a fake agent): every page renders with sample data, edits in memory; per bundle (`--as`) the navigation's entries and every page opened with its permission and refused without it; the old addresses redirected; no script or inline style; a form's message shown once, never from the address; production has no dev switch |
| `test_networks.py` | The address manager's pages in the dev preview (1.10.4.40): Networks, a VLAN's, a subnet's and an address's page, the search and export, Sync now, the scan page and DHCP options; each change held for its page's Apply and applied, the at-once actions, a thing not there answering 404, the forms hidden without `dhcp:write`, the pages refused without `dhcp:read` |
| `test_narrow.py` | Every console page at 375 px in headless Chromium (the test browser image, decision 2.1.8.15): nothing wider than the screen, nothing scrolling sideways inside a card |
| `narrow_probe.py` | Runs inside the test browser image: opens each page at a phone's width over Chromium's DevTools pipe and reports what is past the right edge |
| `test_backups.py` | Settings · Backups in the dev preview: every form accepted and refused, the page refused to someone who is not a Domain Admin |
| `test_apps.py` | Web server · Proxied apps in the dev preview: each form held and applied, and refused; read-only for an auditor, refused without `proxy:read` |
| `test_theme.py` | The theme builder in the dev preview (1.8.6.NEW-modern-look): a palette, a main colour and what follows it, one on its own, the other mode, Fix, saved and back to the site's; the site's theme refused to anyone but an administrator; what is not a colour never reaches a stylesheet |
| `multipart_stream_test.py` | The upload's multipart reader: parts exact whatever piece size cuts a boundary; cut short or not multipart refused |
| `api_call_test.py` | The door of the API for other products: what is passed to fabric-agent and what is answered without asking it. fabric-agent stood in for |
| `session_end_test.py` | The session's end on the page (1.8.2), the production handler over HTTP with a two-second idle limit: the timer's values, the timed stylesheet, Stay signed in and its refusals, the end (to the sign-in, the session dropped), a window closed while the session lives |
| `theme_tokens_test.py` | The theme's 30 colours (1.4.2.NEW-hosted-pages): the console's and the other pages' copies are the same, and the shared look names none of its own |
