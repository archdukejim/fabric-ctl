# src/webui/views

Every page (Jinja2 templates in ../templates, autoescaped, no inline script or style) and the stylesheet; hides tabs, menus and forms the person has no permission for. `from webui import views` imports them all.

| File | What |
|---|---|
| `audit.py` | The audit log page, newest first. |
| `b64.py` | Base64-encode a text for a data: download link. |
| `bind9.py` | The BIND9 tab: forward zone records and the add form, generated reverse zones, or TSIG keys. |
| `changes.py` | A page's Review (manual 1.8.6.5): its pending changes, was and becomes, the queue, results shown once. |
| `account.py` | My account: the person's details, password, sign-in factors, certificates, devices, or Groups I manage. |
| `constants.py` | What the pages show: the navigation (`NAV`), sections, sub-menus, the permissions that show them. |
| `nav_menu.py` | The navigation down the left for one person: the entries they may see, each linked to its first page they may see, the page shown's entry open. |
| `continue_page.py` | The 'Signed in' page that moves on to the target with a meta refresh and a link. |
| `css.py` | The whole stylesheet (static/webui-app/app.css), served as /static/app.css (light and dark colour schemes). |
| `favicon.py` | The browser tab's icon, fabric's symbol (static/webui-app/favicon.svg), served as /static/favicon.svg. |
| `script.py` | The console's one script (static/webui-app/session.js), served as /static/session.js (decision 2.1.8.71). |
| `ended_page.py` | The page a window shows once its timer ran out while the session was in use in another window. |
| `timer_css.py` | The two delays of a page's session warning as a stylesheet, /static/timer.css (no inline style; used without script). |
| `directory.py` | The Directory's pages and 802.1X's devices and roles: the Overview. |
| `groups.py` | Directory · Groups: the list, a group's two levels and their forms, Create group. |
| `devices.py` | 802.1X · Devices: the list, Add device, a device's page. |
| `roles.py` | 802.1X · Device roles: the list, Add device role, a role's page. |
| `kerberos.py` | Directory · Kerberos: sign-in with the domain logon, the realm, the ticket policy, the SPNs. |
| `sites.py` | Directory · Sites: the sites and a site's page (read-only). |
| `access.py` | Directory · Access: the grants, a grant's page and its forms, Add grant; a grant's rights in words. |
| `ous.py` | Directory · OUs: the tree with Create OU, an OU's page with Rename and Delete. |
| `tree.py` | Directory · Browse: the tree beside an OU's contents, the search, the Move to… form. |
| `computers.py` | Directory · Computers: the list (search, filters, 50 a page), a computer's page and its forms, Add computer, Machine groups, a service's keytab command. |
| `paged.py` | A long list's search and paging (People, Groups). |
| `policies.py` | Directory · Policies: the password policy, Group Policy and the sudo rules, one Apply. |
| `people.py` | Directory · People: the list (search, 50 a page), a person's page and its forms, Add person. |
| `error_page.py` | The error page: status, message and a 'Sign in again' link. |
| `freeradius.py` | The FreeRADIUS tab: overview (server, people groups, RADIUS clients, recent decisions) or a setup guide for switches or Windows. |
| `dns_filter.py` | The DNS filter tab: statistics, lists and AdGuard's catalogue, rules, the query log, upstreams |
| `kea.py` | The Kea tab: subnets, reservations with add/remove forms, and leases — or how to turn DHCP on. |
| `openbao.py` | The OpenBao tab: status, unlock methods (with add, rotate and remove views), secrets, disk encryption guide. |
| `overview.py` | The Overview entry's pages: Health (a tile per service with a light and a link to its page), Doctor, Updates. |
| `person_result.py` | The page that shows a person's one-time password once, after creating them or resetting their sign-in. |
| `pki_result.py` | The result page after signing, issuing or converting a certificate: details and every format as a download. |
| `radius_secret.py` | The page that shows a RADIUS client's shared secret once, after adding it or making a new one. |
| `plain_words.py` | Words and dates for people (1.8.8.6): the Jinja filters `plain` (the manual's numbers in brackets left out) and `written` ("3 Oct 2026, 09:12"). |
| `render_page.py` | Render one template in the frame (top bar, navigation, the message of the last action), hiding the pages, sub-menus and forms the signed-in person has no permission for. |
| `stepca.py` | The Step-CA tab: CA details, sign a CSR, new key + certificate, inspect, convert, or the issued list. |
| `lifetimes.py` | PKI → Lifetimes: the lifetimes and renewal, the next renewals, the form for `pki:settings`. |
| `theme.py` | The theme builder (1.8.6.16): palettes, nine main colours and what follows each, every colour on its own, contrast. |
| `theme_css.py` | A theme as a stylesheet, each name and value checked again: nothing but a colour reaches it. |
| `tsig_result.py` | The page that shows a TSIG key's secret and RFC2136 client settings once. |
| `__init__.py` | Imports every function of this folder, so callers keep `module.function` |
| `federation.py` | The Federation tab: sites, replication, conflicts, limits, the address plan. |
| `security.py` | The Security page: the sign-in layers and their raises |
| `job_page.py` | A background job's page: doctor's checks or what an image change did; refreshes itself while it runs |
| `settings.py` | The setup wizard: one step (optional parts, memory, passwords and sign-in, the upstreams, review), the rest carried hidden; the console-only settings read only |
| `settings_plan.py` | A plan of the setup wizard: each change old to new, the parts and memory, what an import ignored; Apply |
| `networks.py` | Networks · Segments (1.10.4.40.1): the list, a VLAN's, subnet's and address's page, Add VLAN, the site's number, a search. |
| `ipam_scan.py` | The scan page: whether the person may scan, Scan now, what answered, Record a find. |
| `dhcp_options.py` | Networks · DHCP options: the sets, the subnets and reservations, a target's effective options and own forms. |
| `option_owner.py` | The subnet or reservation a DHCP options target names (404 when it is not there). |
| `backups.py` | Settings · Backups: the bundles and their checks, Back up now, the schedule, Restore one section with its warning. |
| `apps.py` | Web server · Proxied apps: the apps and their states, an app's settings and the nginx file it renders to. |
