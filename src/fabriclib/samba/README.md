# fabriclib/samba

The optional Windows domain: a Samba AD domain controller on the host's address (manual 1.6.5, 1.6.3). The DC
itself is a container (`templates/samba`, `packaging/images/samba`); what converges the domain runs inside it
(`src/containers/samba`).

| File | What |
|---|---|
| `__init__.py` | Package marker |
| `deploy_samba.py` | The DC's files under `<deploy_base>/samba`: root-only folders, the Administrator's password file, the converge code |
| `read_in_dc.py` | One of the DC's read scripts, through a held process in fabric-agent, otherwise alone (2.1.8.35) |
| `write_bind_dlz.py` | What BIND includes for the AD zone: Samba's DLZ module and the update keytab, once the domain exists (empty before) |
| `suggested_ad_domain.py` | The AD domain setup suggests: a sibling at the top of the organisation's name (2.1.6.11) |
| `suggested_dc_name.py` | The DC's name fabric chooses: the lowest free `dc-NNNN`, `dc-0001` to `dc-1999` (2.1.6.63, 2.1.6.65) |
| `dc_provisioned.py` | Whether this host's DC is installed: the marker its container leaves (positive evidence) |
| `dc_count_text.py` | The domain's DCs as a person reads them: how many used, how many can be added, never which |
| `refuse_named_dc.py` | A settings file naming the DC refused for a new install: fabric names DCs itself (2.1.6.65) |
| `dc_id_range.py` | A DC's uid/gid range from its name: dc-NNNN owns N x 1000000 to N x 1000000 + 999999 (2.1.6.63) |
| `dc_name_problem.py` | Why a name cannot be the DC's: one label of 1-15 characters, not only digits, not the Domain short name |
| `netbios_problem.py` | Why a name cannot be the Domain short name (1.6.3.20): 1-15 characters, not only digits, not the host's or the DC's name, not a neighbouring fabric's |
| `suggested_netbios.py` | The Domain short name setup suggests: the AD domain's first label, or none when that collides |
| `domain_dc_names.py` | The domain's computer names, its DCs apart, read inside this site's DC (a joining site's DC given the lowest free name) |
| `sso_spns.py` | The HTTP SPNs of the site's Kerberos sign-in account (none without Keycloak or Kerberos, or at a read-only DC) |
| `converge_domain.py` | The wanted state handed to the converge code inside the running DC; what changed (after every start and apply) |
| `domain_status.py` | What `fabricctl domain status` shows: the DC, whether it runs, its roles, the policy in force |
| `set_domain_password_policy.py` | Change the password policy in the settings (checked whole, audited); the next apply writes it |
| `check_kerberos_policy.py` | The ticket policy's limits (1.6.12.17.7): checked with the settings |
| `set_kerberos_policy.py` | The ticket policy changed in the settings (checked, audited `AD_KERBEROS_POLICY`); the next apply writes it |
| `kerberos_overview.py` | The realm, its KDCs, the ticket policy, the domain logon's sign-in |
| `run_domain_command.py` | `fabricctl domain status`, `password-policy`, `add-machine`, `sort-machines` and `host-managed` (routing only) |
| `writable_server.py` | The DC a write to the domain goes to: this site's, or a read-only DC's writable partner (`ad_join_server`); refused with none known (2.1.6.52) |
| `allow_rodc_cache.py` | At a site whose DC is read-only: puts `rodc-cache-<dc>` on that DC's password replication allow list, at the writable DC (2.1.6.52) |
| `gpo_request.py` | One ADMX-editor operation inside the DC (`gpo_tool.py`), the request on stdin |
| `run_gpo_command.py` | `fabricctl gpo load / templates / list / show / set / clear / starter` |
| `domain_overview.py` | The Directory tab's domain section: the DC, the policy, this site's machines |
| `gpo_overview.py` | The Group Policy section: templates, the admin settings GPO, a policy search |
| `set_gpo_policy.py` | Set a policy in the site's admin settings GPO (audited; CLI and web UI) |
| `clear_gpo_policy.py` | Put a policy back to Not configured (audited; CLI and web UI) |
| `run_converge.py` | Hand a wanted state to the converge code inside a DC (stdin) |
| `prepare_site.py` | At the root, before answering a join: the new site's DC converged in the domain (its record, groups and accounts), and its join account |
| `finish_join.py` | After this site's DC joined: its join account deleted at the root |
| `replication_status.py` | This DC's inbound replication per partition, read from its own `repsFrom` inside the DC |
| `domain_sites.py` | Every DC's record in the domain, read inside this site's DC (its site and id range; a site moving here) |
| `site_tree_records.py` | Every site's record with its parent and console's address, read inside this site's DC (the site selector, 2.1.8.30) |
| `list_conflicts.py` | AD's `CNF:` objects: names made on two DCs while apart |
| `check_password_policy.py` | The password policy as AD takes it (ranges, minimum age below maximum, lockout at least its window); setup asks again at once, deploy refuses |
| `check_tier_policies.py` | The tiers' own password policies (2.1.6.71): both tiers, each a whole policy as AD takes it, fabric-admin's lockout never 0 (2.1.6.69) |
| `tier_policy_defaults.py` | The tiers' policies an install starts with: copies of the default, fabric-admin's 3 failures then 15 minutes; a tier already set kept |
| `set_tier_password_policy.py` | One tier's password policy changed on the host (`fabricctl domain password-policy --tier`), checked, saved and audited |
| `password_meets_policy.py` | Why the domain would refuse a password a person chose (length, AD's complexity): setup asks again at once (2.1.6.33) |
| `read_policy_changes.py` | The password-policy values a console request carries, typed as the command's options (2.1.2.22) |
| `summarize_roles.py` | The domain-wide (FSMO) roles named plainly: all held here, or which another controller holds (2.1.2.22) |
| `same_domain.py` | Whether the install is in same-domain mode: the AD domain is fabric's own domain (1.6.3.19) |
| `signin_suffix_problem.py` | Why a name cannot be a sign-in suffix (1.6.3.21): a DNS name of two labels or more, at most 64 characters, not the AD domain, not listed twice, not a trusted fabric's |
| `change_signin_suffix.py` | The sign-in suffixes changed in the settings (set, add, remove, clear; checked, root site only, audited `AD_SIGNIN_SUFFIX`); the next apply lists them and takes off the ones no longer set |
| `next_signin_suffixes.py` | The sign-in suffixes after one change, or why it is refused: the rule the command, the console and the menu share |
| `run_signin_suffix_command.py` | `fabricctl domain signin-suffix show\|set\|add\|remove\|clear`: only parses and routes; applies at once unless `--no-apply` |
