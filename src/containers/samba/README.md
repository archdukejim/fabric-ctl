# src/containers/samba

Code that runs inside the Samba AD domain controller (manual 1.6.5.15, S1.3), copied to `<deploy_base>/samba/converge`
and mounted read-only. `converge.py` runs as root inside the DC on its own database (no credentials, no network);
`directory_op.py` signs in over loopback LDAP as the DC's agent account, so AD's limits apply to it.

| File | What |
|---|---|
| `converge.py` | The entry point: the wanted state as JSON on stdin, every part in order, what changed as JSON |
| `finish_restore.py` | After a restore from an online backup: the backup marks removed from sam.ldb, in the DC's image with the DC stopped (1.3.7.6) |
| `make_bind_dns.py` | After a restore from an online backup: BIND's copy of the DNS partitions and its keytab made again (Samba's `samba_upgradedns`, DnsAdmins found by name), in the DC's image with the DC stopped (1.3.7.6) |
| `open_samdb.py` | The DC's database opened locally as the system (optionally allowing schema changes) |
| `repair_role_owners.py` | The roles this DC holds named by its current DN (a renamed AD site left the old text, 1.6.5.24) |
| `ensure_schema.py` | fabric's and sudo's attributes and classes in AD's schema, added once (OIDs AD accepts, Q3), numbered after 0.8.0's with the retired and reserved numbers kept apart; a schema that disagrees is refused before anything is added (1.10.4.31) |
| `ensure_layout.py` | The directory's folders (OU=people, OU=service-accounts, OU=groups with OU=fabric, OU=machines with one OU per type, OU=fabric-hosts, OU=devices, OU=device-roles, OU=networks, OU=sudoers) and `CN=fabric,CN=System` (with `CN=sites`, 1.10.4.32); AD's default containers point at OU=people and OU=machines (1.6.13.2) |
| `ensure_groups.py` | The domain's groups (1.6.13.3): fabric-managed, directory-admins, dc-hosts, the tiers' admin groups, the machine types' groups, `site-<name>` per site, `rodc-cache-<dc>` for a read-only DC (2.1.6.52); fabric's `ldap_groups`, Domain Users as `users` (5000), `fabric-break-glass` |
| `alloc_id.py` | The next number of a range for one use, from this DC's own range first, then its site's other DCs' (2.1.6.63), taken with one conditional change (never twice) |
| `ensure_sso_account.py` | The site's `fabric-sso-<site>` account in OU=service-accounts: Keycloak's Kerberos SPNs, AES only, its keytab exported to `/data/sso.keytab` |
| `ensure_service_accounts.py` | The DC's `fabric-agent-<dc>`, `fabric-keycloak-<dc>`, `fabric-radius-<dc>` in OU=service-accounts (2.1.6.82); a password set only when it no longer signs in |
| `directory_op.py` | fabric-agent's entry point: one directory operation, signed in as the DC's agent account (not the system); the request's DC passed to an operation that takes one |
| `directory_ops.py` | The operations fabric-agent may ask for |
| `ensure_ad_site.py` | The AD site of this fabric site and its subnets from the address plan |
| `set_password_policy.py` | The admin's password policy on the domain object (2.1.6.13) |
| `ensure_tier_policies.py` | The tiers' fine-grained password policies: fabric-admin's (precedence 1) and the Directory Administrators' on directory-admins (precedence 2), 2.1.6.71 |
| `ensure_gpo.py` | One of fabric's GPOs created, linked, its SYSVOL files written, its version bumped on change |
| `root_ca_policy.py` | The Registry.pol that makes fabric's root CA a trusted root on Windows (Q13) |
| `find_gpo.py` | A GPO found by its display name |
| `list_people.py` | Operation `list_people`: the people in OU=people and the groups in OU=groups |
| `create_person.py` | Operation `create_person`: a person in OU=people, a uid from the DC's range, in their site's `site-<name>`, must change their password |
| `get_person.py` | Operation `get_person`: where a person lives, their groups and their details |
| `person_record.py` | A person's details as they are now (AD's standard attributes, 2.1.6.93), the manager by user name |
| `reset_password.py` | Operation `reset_password`: a new one-time password, the account unlocked |
| `add_group_member.py` | Operation `add_group_member`: a person in a group, once |
| `remove_group_member.py` | Operation `remove_group_member`: a person out of a group, once |
| `paths.py` | The DNs of the directory's folders, a machine type's OU, `CN=fabric,CN=System` and a DC's record |
| `read_devices.py` | Operation `read_devices`: the domain's devices and the roles they may use |
| `save_device.py` | Operation `save_device`: a device created or replaced in `OU=devices`, its roles by name |
| `remove_device.py` | Operation `remove_device`: a device deleted |
| `link_device_cert.py` | Operation `link_device_cert`: a certificate fingerprint recorded on a device or forgotten |
| `save_role.py` | Operation `save_role`: a device role (a group with `fabricRole`) in `OU=device-roles` |
| `remove_role.py` | Operation `remove_role`: a role deleted, refused while devices carry it |
| `share_winbind.py` | winbind's privileged pipe in FreeRADIUS's group (root, 0750), for PEAP through `ntlm_auth` |
| `ensure_networks.py` | The site's networks as `fabricNetwork` entries (`<site>/<name>`, marked with the site) in OU=networks (the address plan), kept to match; never the address manager's subnets (1.10.4.33) |
| `ensure_site_record.py` | The site's record in `CN=sites,CN=fabric,CN=System`: its number and DHCP options (1.10.4.32) |
| `ensure_domain_options.py` | At the root: the domain's DHCP option set, `CN=dhcp-options,CN=fabric,CN=System` (1.10.4.32) |
| `plan_cidrs.py` | The networks of the site's plan subnets, for its AD site's subnets (1.10.4.33) |
| `read_plan.py` | Operation `read_plan`: the sites' records, the option sets, each site's VLANs, subnets, ranges and addresses (1.10.4.32, 1.10.4.33) |
| `write_plan.py` | Operation `write_plan`: changes to the plan, a site's number and the option sets, in order (1.10.4.33) |
| `read_scan_requests.py` | Operation `read_scan_requests`: a site's scan requests, their answers and who made them (1.10.4.36) |
| `write_scan_request.py` | Operation `write_scan_request`: a scan request added, answered or removed (1.10.4.36) |
| `read_usn.py` | This DC's highest committed USN, read anonymously on loopback: the plan poll's first step (1.10.4.26) |
| `read_networks.py` | Operation `read_networks`: the address plan, every site's networks in one search |
| `create_machine.py` | Operation `create_machine`: a machine pre-created in its type's OU under OU=machines (or OU=machines itself) with a one-time join password, in its type's and its site's groups and fabric-managed |
| `sort_windows_machines.py` | Operation `sort_windows_machines`: Windows machines that joined themselves into OU=machines moved into OU=servers or OU=desktops by their operatingSystem, those moved before skipped (manual 1.6.13.3) |
| `adopt_linux_machines.py` | Operation `adopt_linux_machines`: Linux machines of the site's group joined with an admin's password made members of fabric-managed, once, unless their join said unmanaged (manual 1.6.11.6) |
| `host_groups.py` | Host groups and fabric's sudo rules (1.6.11.7): their names (`hosts-<name>`), marks, a host group's machines as sudo host names, the domain's rules |
| `list_host_groups.py` | Operation `list_host_groups`: the domain's `hosts-<name>` groups, their machines and the sudo rules naming each |
| `create_host_group.py` | Operation `create_host_group`: a host group in OU=groups |
| `remove_host_group.py` | Operation `remove_host_group`: a host group deleted, refused while a sudo rule names it |
| `set_host_group_member.py` | Operation `set_host_group_member`: a machine in or out of a host group, the sudo rules' hosts refreshed |
| `list_sudo_rules.py` | Operation `list_sudo_rules`: the rules in OU=sudoers, each fabric's editor's, a grant's or an admin's own |
| `add_sudo_rule.py` | Operation `add_sudo_rule`: a sudo rule of fabric's editor (ALL commands to everyone refused) |
| `remove_sudo_rule.py` | Operation `remove_sudo_rule`: one of the editor's rules deleted (never an admin's own) |
| `refresh_sudo_hosts.py` | The editor's rules on a host group, and the grants' rules on their computed where group, name its machines' short and DNS names as sudoHost (after a member change, at a compile, at convergence) |
| `windows_baseline_policy.py` | The site's Windows baseline, linked at OU=machines: wait for the network at log-on, the domain's time, Wired AutoConfig and the 802.1X profile (start-up script) |
| `directory_scope.py` | Where fabric finds its people and groups, in any OU: one rule (2.1.6.106) |
| `read_conflicts.py` | The objects AD renamed `CNF:`, in every partition (1.9.8.5) |
| `roles_and_policy.py` | The domain-wide roles' owners and the password policy, in samba-tool's words, as an operation (2.1.8.35) |
| `directory_size.py` | How much the directory holds, for the sizing advice (1.8.8.8) |
| `member_gpo_filter.py` | A GPO at the domain's root every member takes, denied to the DCs and the fabric hosts |
| `member_dns.py` | The host's coming move: its record, and the GPO naming the DNS servers to Windows members (2.1.1.79) |
| `move_tool.py` | The announced move's entry point (as root, like gpo_tool): prepare, status, cancel |
| `gpo_tool.py` | fabric's ADMX editor's entry point: one operation (load, templates, policies, show, set, clear) as JSON |
| `admx_store.py` | The domain's central store: templates saved, and every policy they define read as Windows' editor reads them |
| `policy_entries.py` | What a policy writes to the registry (enabled with its elements, disabled), and which values are its own |
| `admin_gpo.py` | The site's `fabric: <site> admin settings` GPO, linked at OU=machines: what it sets, and writing it |
| `list_machines.py` | Operation `list_machines`: the domain's computer accounts (in any OU, all_machines) with their type (its type group, 2.1.6.99), state and last logon |
| `all_machines.py` | The domain's computer accounts in any OU but AD's Domain Controllers (1.8.8.5) |
| `find_machine.py` | A machine by its name, in any OU (all_machines; for set_machine, remove_machine, place_fabric_host, move_object) |
| `place_fabric_host.py` | Operation `place_fabric_host`: the site's fabric host's account moved into OU=fabric-hosts, made a member of fabric-managed and dc-hosts (and `rodc-cache-<dc>` at a read-only DC, 2.1.6.52), marked as the fabric host (manual 1.6.11.11) |
| `set_machine.py` | Operation `set_machine`: disable a machine, or enable it again |
| `remove_machine.py` | Operation `remove_machine`: a machine removed from the domain |
| `find_person.py` | A person by user name, in OU=people (for set_person and remove_person) |
| `set_person.py` | Operation `set_person`: disable a person, or enable them again |
| `set_site_tree.py` | Operation `set_site_tree`: a site's place in the federation on its record, its parent and console's address (auxiliary class `fabricSiteTree`, 2.1.8.30) |
| `remove_person.py` | Operation `remove_person`: a person removed from the domain |
| `ensure_join_account.py` | At the root: the temporary account a new site's DC joins with (Domain Admins, expires in an hour) |
| `ensure_site_link.py` | A site's AD site link to its parent (cost 100, 15 minutes, change notification) |
| `set_gpo_acl.py` | One GPO folder's file ACLs from its AD object (a site's DC lacks the domain's other GPO folders) |
| `read_replication.py` | This DC's inbound replication per partition, from its own `repsFrom` (works at a read-only DC too) |
| `pull_sysvol.py` | The GPO folders this DC does not own, copied over SMB from the DC that owns each (run every 5 minutes by the entrypoint) |
| `id_layout.py` | A DC's id range from its name (dc-NNNN: N x 1000000, 2.1.6.63), the fixed ranges inside it (offsets by kind), and the check that a range is a DC's |
| `read_dc_names.py` | The domain's computer names, its DCs and their records apart (a parent gives a joining site's DC the lowest free name, 2.1.6.65) |
| `read_sites.py` | Every DC's record in the domain: its name, its site and its id range |
| `read_site_tree.py` | Every site's record with its parent and console's address (the site selector, 1.8.6.12) |
| `acl_entries.py` | Access entries added once (compared parsed, object entries by their attribute) and a principal's SID |
| `remove_ipv6_records.py` | The AD zones on IPv4 only (2.1.6.29): every AAAA record removed (the DC listens on IPv4) |
| `ensure_dc_address.py` | The DC's own records in the AD zones at its address only (2.1.1.74): after a move its old address, the one its own name held, removed from its name, `@`, DomainDnsZones, ForestDnsZones and `gc._msdcs`; its address added |
| `ensure_dc_record.py` | The DC's record in `CN=dcs,CN=fabric,CN=System` (2.1.6.79): its site, its id range and a mark per fixed range; a read-only DC's is written by the writable DC |
| `dc_info.py` | Operation `dc_info`: a DC's record: its site, id range and its ranges' marks |
| `domain_facts.py` | Operation `domain_facts`: the domain's functional level and its DCs, writable or read-only |
| `ad_time.py` | An AD timestamp as ISO text (a last sign-in) |
| `group_names.py` | The names of the domain's groups (1.6.13.3): the fixed ones, `site-<name>`, `machines-<type>`, `rodc-cache-<dc>` |
| `ensure_directory_acl.py` | directory-admins' rights (2.1.6.81): full control and GPO links on OU=people, OU=service-accounts, OU=machines and OU=groups, denied on fabric's accounts, the tiers' groups and OU=fabric; the agents' and Keycloak's rights |
| `ensure_ou_rights.py` | The same rights on the admins' own OUs at the domain's root, and the right to create an OU there, not inherited (2.1.6.102) |
| `protect_top_tier.py` | The top tier kept out of directory-admins' reach: the protected accounts and groups (AdminSDHolder) never inherit from the folders (2.1.6.81) |
| `ensure_top_tier.py` | An account made a member of Enterprise, Schema and Domain Admins, the top tier's denies written at once (2.1.6.68) |
| `ensure_enterprise_admin.py` | Run as root from fabric-ctl: `fabric-admin`, the Enterprise Admin, made once in OU=people with the generated password (JSON on stdin) and put in AD's top tier (2.1.6.69) |
| `reset_break_glass.py` | Run as root from fabric-ctl (`fabricctl admin reset-break-glass`): `fabric-admin`'s new generated password set (JSON on stdin) and the account unlocked; a disabled account reported, never enabled (2.1.6.75) |
| `grant_names.py` | The grants' vocabulary (1.6.13.4, 1.6.13.5, 1.6.13.12): the name rule, the rights by category (networks too, with its sites), the computed groups' and GPOs' names, the shipped grants and the templates |
| `grant_store.py` | The grant store in `CN=grants,CN=fabric,CN=System`: one `msDS-App-Configuration` per grant, its JSON in `msDS-Settings`; the compiler's record of the sets |
| `check_grant.py` | A grant as it may be stored, or why not (its name, who and where, the tiers' groups and the DC hosts refused, the rights, sudo of every command for everyone; networks rights with their sites, 1.6.13.12) |
| `grant_members.py` | A group's people and computers (nesting and primary groups followed); those no grant reaches (the top tier, fabric's accounts, the DC hosts); a grant's reach |
| `ensure_computed_group.py` | A computed group in OU=fabric,OU=groups with exactly its members (a POSIX one for sudo); the computed groups there |
| `access_policy.py` | A set's (or the fallback's) security template: sign-in at the keyboard and remotely, local administrators, always with Administrators and `local-admin` |
| `set_gpo_filter.py` | A GPO's security filtering as GPMC sets it: one group applies it, or every machine; some denied it (the fallback: the DCs and dc-hosts, 2.1.6.98) |
| `order_gpo_links.py` | One GPO's link put first in an OU's `gPLink` (the lowest precedence): the fallback (2.1.6.87) |
| `unlink_gpo.py` | One GPO's link taken out of an OU's `gPLink` where found (an upgrade: the access GPOs' old links at OU=machines, 2.1.6.98) |
| `remove_gpo.py` | One of fabric's GPOs unlinked everywhere and deleted with its SYSVOL folder (a set no longer wanted) |
| `ensure_grant_sudo.py` | One `sudoRole` per grant with sudo (`grant-<name>`, `%grant-<name>-who`), its hosts its where group's machines |
| `compile_grants.py` | The grants compiled: computed groups, the sets of machines with one GPO each and the fallback, linked at the domain's root (2.1.6.98), the fallback first, the admins' rights on their root OUs, the sudo rules (at the root's writable DC) |
| `explain_grants.py` | Which grants reach a person (and on a machine), and why; what they may do there |
| `ad_sites.py` | AD's sites as fabric wrote them: each with its DCs, subnets and site links (Sites, 1.6.12.8) |
| `reaching_grants.py` | The grants that reach a computer, and what each gives there (its page, 1.6.12.6) |
| `ship_grants.py` | The grants a fresh install ships (1.6.13.5), made once at the root; 0.9.0's `network-plan` (1.6.13.12) once too, on an upgraded 0.8.0 domain as well |
| `grants_tool.py` | The grants' entry point (as root, like gpo_tool): list, show, add, set, remove, compile, explain, reaching |
| `authorize_action.py` | fabric-agent's check (1.6.12.17): the caller's tier, the grants' people, machines and networks rights (at a site, 1.6.13.12), a group's two levels; refused with why |
| `find_client.py` | A product's client by its account: `client-<name>` in OU=service-accounts, nowhere else (1.3.3.3.1) |
| `create_client_account.py` | A client's account made: disabled, a random password nobody is given, a uid from the service range; refused when a person, group, machine or account has the name |
| `remove_client_account.py` | A client's account deleted, and with it its place in every group |
| `list_client_accounts.py` | The clients the directory holds, each with its groups |
| `client_tool.py` | The clients' entry point (as root, like grants_tool): list, add, remove |
| `group_kind.py` | A group's kind: AD's, a tier's, a bundle's, fabric's, filled, computed, a machine group, an admin's own |
| `group_store.py` | A group's managers and controls in `CN=groups,CN=fabric,CN=System` (one `msDS-App-Configuration` per group, by objectGUID) |
| `local_admin_store.py` | The local-admin switches in `CN=local-admin,CN=fabric,CN=System` (one `msDS-App-Configuration` per target: `dc-host-<dc>`; off when absent), with the alert's acknowledgement until the switch next changes |
| `local_admin_tool.py` | The switches' entry point (as root): get at any DC, set or acknowledge (ack) at a writable one (a read-only one names the writable) |
| `group_uses.py` | Where a group is used: grants, sudo rules, other groups' managers |
| `list_groups.py` / `group_scope.py` / `managed_groups.py` | The groups and kinds; one group's two levels; the groups a person manages |
| `create_group.py` / `remove_group.py` / `set_group_managers.py` | An admin's own group made (with a gid), deleted (unused only), its managers set |
| `ou_paths.py` | OUs by path; where an admin's own OU and a moved object may go (anywhere but fabric's closed folders and the Domain Controllers, 2.1.6.101); fabric's fixed OUs |
| `may_hold.py` | Where a person, machine or group may be put by a move or Create in… (each kind's folder tree until 2.3.8.6): the one place to widen |
| `browse_ou.py` | Operation `browse_ou`: the directory browser's read, one level at a time (1.8.8.4) |
| `own_object.py` | Whether an object is one of fabric's own, which stays where fabric put it (2.1.6.100) |
| `list_ous.py` / `create_ou.py` / `rename_ou.py` / `delete_ou.py` | The OU tree; an admin's own OU made, renamed, deleted (empty only) |
| `move_object.py` / `set_machine_type.py` / `set_machine_site.py` | A person's, machine's or group's OU (Move to…, 1.8.8.5; within its kind's folder until 2.3.8.6); a computer's type group, site groups |
| `list_spns.py` | Every SPN and its account, duplicates flagged |
| `edit_person.py` / `unlock_person.py` | A person's details, AD's standard attributes (2.1.6.93); a lockout cleared |
| `change_own_password.py` | A person's own password: bound as them over NTLM, the change theirs (stdin only) |
| `domain_admin.py` | Whether a person is one of Domain Admins (RID 512, nested), for the console's Backups page (1.3.7.12) |
| `signin_name.py` | The pass over people's one rule (1.6.3.21): the long name a person should have, and the names set by hand that are left alone |
| `ensure_signin_suffixes.py` | The domain's sign-in suffixes (`uPNSuffixes`), fabric's record of the ones it listed (only those are ever taken off), and the pass over people's long names; nothing written where no suffix was ever set (1.6.3.21) |
| `zone_publish_plan.py` | The publisher's plan in same-domain mode (1.4.1.15.2), pure: what a publish adds, changes, removes and leaves alone in AD's zone, the clashes it skips, and the list of its names written first and last |
| `dns_record.py` | One record of AD's zone between the directory's packed form and the publisher's (type, value) pair (1.4.1.15.2) |
| `read_zone.py` | Every live record of AD's zone for the domain; where that zone is kept |
| `write_zone_node.py` | One name of AD's zone given exactly these records, or taken out |
| `zone_published.py` | The publisher's list of the names it wrote, one entry each in `CN=dns-published,CN=fabric,CN=System` (no schema change) |
| `publish_zone.py` | fabric's records written into AD's zone: added, changed, removed, clashes skipped and named; every record packed before anything is written |
| `zone_tool.py` | The publisher's entry point (as root, like move_tool): publish, status, holders |
| `carry_tool.py` | The carry-over's entry point (as root, like zone_tool): export, import (1.3.7.16.2) |
| `carry_people_out.py` | The domain's people and the admins' own groups as another domain takes them: fields, ids, state, groups by kind, each password's hash |
| `carry_grants_in.py` | The old domain's grants stored again under their names, checked as one made by hand; one of a name that is here is left, one naming a group or site this domain lacks is listed (1.3.7.16.2, 1.6.13.4) |
| `carry_sudo_in.py` | The old domain's host groups made again empty and the editor's sudo rules made again, checked as one made by hand; what is here is left, what was made outside fabric's editor is listed (1.3.7.16.2, 1.6.11.7) |
| `carry_people_in.py` | The same made again in this domain under the same names and ids, the hash stored as it was; every clash listed and left; a tier's group never given |
