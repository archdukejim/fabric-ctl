# src/webui/routes

Every page (GET) and action (POST) behind the gates; each takes the request handler for send / redirect / deny.

| File | What |
|---|---|
| `bind9_page.py` | Render the BIND9 tab: forward zone records, generated reverse zones or TSIG keys. |
| `directory_page.py` | Render the Directory's Overview and 802.1X's devices and roles. |
| `groups_page.py` | Directory · Groups: the list, Create group, a group's page. |
| `devices_page.py` | 802.1X · Devices. |
| `roles_page.py` | 802.1X · Device roles. |
| `device_post.py` | 802.1X's device and device role forms, each held for its page's Apply. |
| `radius_page.py` | 802.1X's RADIUS clients: a client's and a group mapping's page, the add pages. |
| `kerberos_page.py` | Directory · Kerberos. |
| `sites_page.py` | Directory · Sites: the list, a site's page. Unrouted since 2026-11-14 (1.8.6.14; S18). |
| `site_link.py` | /sites/<name>: the site selector's link, a 303 to that site's console from fabric-agent's list (no open redirect). Unrouted since 2026-11-14 (one site per console, 1.8.6.14; stale-code register S18). |
| `one_site.py` | The console shows only its own site (2.1.8.68): `other_site`, and `ONE_SITE`, the words of its 404. |
| `access_page.py` | Directory · Access: the grants, Add grant, a grant's page. |
| `ous_page.py` | Directory · OUs: the tree, an OU's page. |
| `tree_page.py` | Directory · Browse: the tree, an OU's contents, a search, Move to… (1.8.8.4). |
| `places_for.py` | The OUs a create form's Create in… offers for a kind (the DC's rule, 1.8.8.5). |
| `computers_page.py` | Directory · Computers: the list, Add computer, Machine groups, a computer's page. |
| `policies_page.py` | Directory · Policies: its three tabs. |
| `people_page.py` | Directory · People: the list, Add person, a person's page. |
| `directory_post.py` | Devices, device roles, people, machines, Group Policy: each form maps to one fabric-agent call. |
| `changes_post.py` | A page's pending changes (manual 1.8.6.5): Apply (one job), Discard, Drop one. |
| `account_page.py` | My account's pages (manual 1.8.6.6): /account and /account/groups. |
| `account_post.py` | My account's forms: the own password (at once), a managed group's members (held). |
| `held.py` | Hold a change for its page's Apply and go back saying so (shared by the forms that hold). |
| `get_page.py` | Route a signed-in GET to its page (the navigation of manual 1.8.6.4); an old address to its new one. |
| `moved_to.py` | Where an old address of the console answers now (manual 1.8.6.4), or None. |
| `openbao_page.py` | Render the OpenBao tab: status, unlock methods and their add/rotate/remove forms, secrets, disk encryption. |
| `kept_post.py` | A page's Refresh (1.8.9.4). |
| `note_kept.py` | A page drawn from kept data says so (1.8.9.4). |
| `post_action.py` | Route a signed-in, CSRF-checked POST to its action. |
| `dns_filter_page.py` | The DNS filter tab: overview, lists, rules, the query log (dns:querylog), settings |
| `dns_filter_post.py` | The DNS filter tab's changes: lists, rules (also Allow / Block from the query log), upstreams, fetch now |
| `kea_post.py` | The Kea tab's changes: reservations, subnets (name, VLAN, notes, pools), options, client classes |
| `radius_post.py` | RADIUS clients: add, new shared secret, remove — saved and applied at once; a secret is shown once on its own page, never in a URL. |
| `saved_and_applied.py` | Run a change that fabric-agent saves and applies at once, and go back to its page with the outcome as its message. |
| `stepca_page.py` | Render the Step-CA tab for one sub-view, with the CA summary, linkable devices and the issued list where needed. |
| `stepca_post.py` | Manual PKI: each Step-CA form maps to one fabric-agent operation. |
| `lifetimes_page.py` | Render PKI → Lifetimes from the agent's read. |
| `theme_files.py` | What each page loads to be drawn in a theme (1.8.6.16): its stylesheet and the tab's icon. |
| `theme_page.py` | The theme builder (1.8.6.16): a person's theme and the site's. |
| `theme_post.py` | The theme builder's form: every button sends all of it; changes wait in the session until saved. |
| `tsig_post.py` | TSIG keys: create and rotate at once (BIND takes them at once), remove held for DNS' Apply. |
| `vault_post.py` | Change the vault's unlock methods: rotate the key, test or remove a method, or add a USB stick, security key or KMIP HSM — each one fabric-agent call after a recent sign-in and the host name typed as confirmation. |
| `zone_post.py` | DNS records: add one to a zone, or delete one, held for DNS' Apply. |
| `landing_post.py` | The landing page's links: link a record of the site's zone from it, or stop, held for DNS' Apply. |
| `picked_record.py` | The record a DNS form names: its select's type, index and name (joined by bars), or the three fields. |
| `links_post.py` | Linked zones (1.4.1.14): add one, change its servers or remove it, held for DNS' Apply. |
| `zones_post.py` | DNS zones: add one, or remove one with its records, held for DNS' Apply. |
| `__init__.py` | Empty; makes it a package |
| `security_post.py` | The Security page's changes: a recent sign-in, the admin's own certificate before turning it on, then the agent |
| `overview_post.py` | The Overview's jobs: Run doctor, and update or roll back one service's image; then the job's page |
| `settings_page.py` | The setup wizard's pages: a step filled in with today's settings; the settings file's download |
| `relaxations.py` | The security relaxations that are on, for both Settings pages (none without status:read; None when unreadable). |
| `settings_post.py` | The setup wizard's forms: Back and Next, the plan (typed or imported), Apply after a recent sign-in, Dismiss |
| `finish_setting_up.py` | The wizard on the Overview: Finish setting up until it is finished, and the first Overview of a sign-in opening it |
| `networks_page.py` | Networks · Segments (1.10.4.40.1): a site's plan, a VLAN's, subnet's and address's page, Add VLAN, the site's number, a search; the CSV export. |
| `networks_scan_page.py` | The scan page, a page of Networks: whether the person may scan here, the subnets to scan. |
| `options_page.py` | Networks · DHCP options: the sets, a subnet's or reservation's options and netboot, a target's effective options. |
| `networks_post.py` | POST /networks/...: a plan change held for Networks' Apply; Sync now at once; the scan page's and DHCP options' forms. |
| `networks_scan_post.py` | The scan page's forms: Scan now and Scan at <site> at once, a find recorded held for Networks' Apply. |
| `options_post.py` | DHCP options' forms, each held for its page's Apply. |
| `backups_page.py` | Settings · Backups (1.3.7.9): the page, a bundle's Restore steps, a bundle's download streamed. |
| `backups_post.py` | Backups' forms: Back up now and Restore one section (jobs), the schedule; Domain Admins after a recent sign-in. |
| `backups_upload.py` | Upload a bundle: the form's file part streamed to fabric-agent after the CSRF field (1.3.7.9). |
| `api_call.py` | The API for other products: `/api/v1/…` with a client's bearer token passed to fabric-agent, its answer returned as JSON; no session, cookie or form read (1.3.3.3.2). |
| `apps_page.py` | Web server · Proxied apps (1.8.10.12): the list and an app's page (404 for an app not there). |
| `apps_post.py` | Proxied apps' forms: add, edit, enable, disable, remove, each held; turning sign-in off after a recent sign-in. |
