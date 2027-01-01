# templates/webui-app

The page templates (Jinja2, rendered by `views/render_page.py` with autoescape; no inline script or style, so pages work under the strict Content-Security-Policy). `base.html` is the frame every page extends.

| File | What |
|---|---|
| `audit.html` | The audit page |
| `base.html` | The frame: the top bar, the navigation down the left (only the entries and pages the person may see), the message of the last action |
| `pattern.html` | The page pattern's macros (manual 1.8.6.3): a status light, the actions bar, an empty state, a detail page's facts, a list |
| `bind9.html` | The bind9 page |
| `changes.html` | A page's Review: pending changes, Apply and Discard, the queue, one-time results |
| `account.html` | My account: details, the password form, sign-in factors, certificates and devices; Groups I manage |
| `continue.html` | The continue page |
| `directory.html` | The Directory's Overview; 802.1X's devices and roles |
| `groups.html` | Directory · Groups: the list, a group's page, Create group |
| `devices.html` | 802.1X · Devices: the list, Add device, a device's page |
| `roles.html` | 802.1X · Device roles: the list, Add device role, a role's page |
| `device_macros.html` | The device and device role forms' fields |
| `kerberos.html` | Directory · Kerberos: domain sign-in, the realm and KDCs, the ticket policy, the SPNs |
| `sites.html` | Directory · Sites: the sites, replication, a site's page |
| `access.html` | Directory · Access: the grants, a grant's page, Add grant |
| `ous.html` | Directory · OUs: the tree, an OU's page |
| `tree.html` | Directory · Browse: the tree, an OU's contents, Move to… |
| `computers.html` | Directory · Computers: the list, a computer's page, Add computer, Machine groups, a keytab command |
| `policies.html` | Directory · Policies: the password policy, Group Policy, the sudo rules |
| `people.html` | Directory · People: the list, a person's page, Add person |
| `error.html` | The error page |
| `symbols.html` | Macros: fabric's symbol (2.1.8.NEW-symbol) and the navigation's icons, drawn in the theme's colours |
| `ended.html` | The page a window shows once its timer ran out while the session lives elsewhere: no data, a link back |
| `freeradius.html` | The freeradius page |
| `dns_filter.html` | The DNS filter tab |
| `kea.html` | The kea page |
| `openbao.html` | The openbao page |
| `overview.html` | The overview page |
| `person_result.html` | The person result page |
| `pki_result.html` | The pki result page |
| `radius_secret.html` | The radius secret page |
| `stepca.html` | The stepca page |
| `lifetimes.html` | PKI → Lifetimes: fabric's own, ACME, hand-issued and 802.1X lifetimes, the next renewals, the limits |
| `theme.html` | The theme builder (1.8.6.NEW-modern-look): palettes, main colours, contrast with Fix, Advanced, an example |
| `tsig_result.html` | The tsig result page |
| `federation.html` | The Federation tab |
| `security.html` | The Security page (sign-in layers, raises, Kerberos on/off; lowering shown as the host command) |
| `job.html` | A background job (doctor, an image update, the setup wizard's apply, Back up now, a section restored), with a meta refresh while it runs |
| `settings.html` | The setup wizard: one step at a time with the others carried hidden, the console-only settings read only, Export, Import, Dismiss |
| `backups.html` | Settings · Backups (1.3.7.9): the bundles with their checks and Download, Upload, Back up now, the schedule, Restore one section or the whole bundle with its warning in full, the last whole restore's log |
| `settings_plan.html` | A plan of the setup wizard: the changes old to new, the parts and the memory plan, what was ignored; Apply |
| `networks.html` | Networks · Segments (1.10.4.40.1): the list, a VLAN's, subnet's and address's page, Add VLAN, the site's number, a search |
| `ipam_scan.html` | The scan page, a page of Networks |
| `dhcp_options.html` | Networks · DHCP options |
| `apps.html` | Web server · Proxied apps (1.8.10.12): the list, Add an app, an app's Edit (its custom section for Domain Admins only), Enable or Disable, Remove, and What nginx gets |
