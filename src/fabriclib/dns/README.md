# fabriclib/dns

DNS zones and records as stored in `vars.yaml` (`dns:`), plus TSIG keys
(`tsig_keys`), BIND ACLs (`bind_acls`) and their update policies
(`bind_acl_policies`), used by fabric-agent (web UI), the `fabricctl tsig` /
`fabricctl acl` commands and the `fabricctl --interactive` editor alike. Publishing happens
through apply (`deploy.py`), which reloads only changed zones; a zone added or removed is published in
seconds (`publish_zone_list.py`).

| File | What |
|---|---|
| `constants.py` | Supported record types; the private-use top-level domains (a zone under them hides no public name) |
| `zone_name.py` | Zone key → zone name (`dynamic_zone_var` is the main domain) |
| `validate_record.py` | Build a record dict from user input (one value or the type's own fields), rejecting anything unsafe for a zone file |
| `format_value.py` | Human-readable right-hand side of a record (as rendered in the zone file) |
| `sync_status.py` | Serial BIND is serving vs. the deployed zone file |
| `rndc.py` | Run `rndc` inside the bind9 container (argument list, never a shell) |
| `zone_content_changed.py` | Rendered vs deployed zone file, ignoring the SOA serial |
| `find_changed_zones.py` | The rendered zones whose records changed (the deploy engine installs them) |
| `changed_names.py` | The names whose records an apply or Sync now is about to change, so the filtering resolver forgets them (2.1.10.46) |
| `freeze_and_install.py` | Before BIND restarts: freeze a changed zone, wait for BIND's own write of its journal, then put the new file in place (manual 1.4.1.5) |
| `set_negative_ttl.py` | A zone fabric does not render again (the DHCP subzone) given a new negative-caching TTL under the running BIND: freeze, edit the SOA, thaw (2.1.4.9) |
| `install_zone_file.py` | Put a zone file in place with a fresh mtime and drop its stale journal; a reverse zone keeps the PTRs DHCP registered |
| `merge_dynamic_records.py` | Kea's PTR and DHCID records from the file being replaced, merged into fabric's regenerated reverse zone (2.1.10.7) |
| `reload_zone.py` | Swap a zone under a running BIND (freeze/thaw, or reload for static zones) until it serves the new serial |
| `served_serial.py` | The SOA serial BIND serves for a zone now (`rndc zonestatus`) |
| `zones_bind_lacks.py` | The zones a running BIND does not know though fabric has their files (a zone list installed but never reconfigured): the apply then reconfigures BIND |
| `apply_dns.py` | DNS' own Apply (2.1.8.24): everything rendered, only BIND's files and the landing page installed, `rndc reconfig` and the changed zones swapped in, health-gated |
| `landing_cert_stale.py` | Whether the landing page's certificate still holds exactly the page's names, and what a full apply would change (2.1.8.29) |
| `list_zones.py` | Zones with record counts (flagging hand-written reverse zones) |
| `ptr_for_ip.py` | Reverse zone and PTR label for an address — or why it gets none (public, loopback, link-local) |
| `reverse_zones.py` | Reverse zones + PTRs generated from all forward A/AAAA records (one per address); used by apply and the web UI |
| `zone_detail.py` | One zone's records (A/AAAA with their automatic PTR, fabric's own names marked, landing links) and sync status (`docker exec … rndc zonestatus`) |
| `add_record.py` | Validate and add a record (locked, audited) |
| `update_record.py` | Replace a record in place, the old kept if the new is refused (locked, audited) |
| `remove_record.py` | Remove a record, refusing if it changed since it was shown or is one of fabric's own names (locked, audited) |
| `set_record_link.py` | Link a record of the site's zone from the landing page, or stop linking it (locked, audited) |
| `add_zone.py` | Add a forward zone, refusing names BIND already answers for and public names not ticked as hidden; served in seconds (locked, audited, rolled back if BIND or the resolver refuses) |
| `remove_zone.py` | Remove a forward zone with its records once its name is typed again; refused while a TSIG key or ACL policy names it (locked, audited, rolled back if BIND or the resolver refuses) |
| `publish_zone_list.py` | The quick path for a zone change: BIND's configuration and the new zone files rendered, `rndc reconfig`, then the resolver's configuration rendered and reloaded |
| `normalize_tsig_keys.py` | Validate `tsig_keys`, fill defaults, take embedded secrets out (they belong in fabric's secrets: `fabric-secrets.yml` or OpenBao) |
| `add_tsig_key.py` | Add a TSIG key (new or existing secret) to vars + secrets (locked, audited) |
| `remove_tsig_key.py` | Remove a TSIG key, its secret, its `key` entries in every ACL and the `rfc2136.ini` fabric wrote for it (locked, audited) |
| `list_tsig_keys.py` | TSIG keys with their effective update rights (own + ACL policies) and ACLs |
| `replace_tsig_secret.py` | Give a key a secret you supply, or a newly generated one (locked, audited) |
| `update_tsig_key.py` | Change what a key may update: records, any name, types, zone, algorithm, `rfc2136.ini` path, or an Edit names change (`edit_tsig_names`); secret untouched (locked, audited) |
| `edit_tsig_names.py` | A key's names added or removed one at a time, a record with its aliases added or removed whole, a Custom key's scope and types; every refusal of 1.4.1.9.3 (2.1.4.13) |
| `zone_records_for.py` | A zone's records found by the zone's name (a key's `domain`) |
| `record_aliases.py` | An A or AAAA record's aliases in its zone: every CNAME pointing at it, chains included, loops cut (2.1.4.14) |
| `file_zones.py` | The zones BIND serves from a rendered file, with their records: not the domain's own in same-domain mode, and each challenge zone then (1.4.1.15) |
| `alias_grants.py` | What each key's `records_with_aliases` grants as the zone is now: BIND's grants at every render, and the key's page (2.1.4.14) |
| `key_record_choices.py` | The zone's A, AAAA and CNAME names a key's names are picked from, an address with its aliases (2.1.4.12) |
| `tsig_key_mode.py` | A key's mode as shown: ACME (DNS-01) when it holds no more than ACME mode gives, else Custom (2.1.4.12) |
| `acme_picks.py` | ACME mode's picks checked against the zone's records (the console's New key, `tsig add --mode acme`) |
| `ask_tsig_scope.py` | `tsig add` with no scope: the mode, the zone and its records (or Custom's scopes) asked in a terminal |
| `drop_removed_names.py` | A record removed: its grant dropped from the zone's ACME keys, with a note (2.1.4.12) |
| `rename_tsig_names.py` | A record renamed (the host's own): the site zone's keys granted the new name (2.1.4.12) |
| `tsig_record_notice.py` | The keys a new CNAME gives a right (an alias of a record held with its aliases): the Review's row and the audit (2.1.4.14) |
| `rfc2136_settings.py` | The `rfc2136.ini` text a certbot-style client needs for one key (used by apply and the web UI) |
| `create_zone_tsig_key.py` | Web UI: a new key limited to one forward zone and one scope (listed hosts' ACME, zone ACME, any name + types) |
| `rotate_tsig_key.py` | Web UI: new generated secret for a key, returned with its `rfc2136.ini` text |
| `run_tsig_command.py` | `fabricctl tsig list/add/update/set-secret/rotate/remove` (applies after a change) |
| `set_key_acls.py` | Put a TSIG key in ACLs or take it out (of all, when the key is removed); keeps the key's own `acls` in step (locked, audited) |
| `builtin_acls.py` | The ACLs fabric always renders (protected from removal) |
| `add_acl_entries.py` | Create a BIND ACL or add validated entries (IP, CIDR, `key <tsig>`, ACL, built-ins, `!`) (locked, audited) |
| `remove_acl_entries.py` | Remove ACL entries or a whole ACL and its policy (built-ins protected; locked, audited) |
| `normalize_acl_policies.py` | Validate ACL update policies (hosts or any name, record types, zone) |
| `set_acl_policy.py` | Set or clear the update policy every TSIG key in an ACL inherits (locked, audited) |
| `run_acl_command.py` | `fabricctl acl list/add/remove/policy` (applies after a change) |
| `reverse_by_hand.py` | The reverse names whose PTR is set by hand, by zone (DHCP's key is denied them, 2.1.10.20) |
| `publish_plan_records.py` | The same quick path for the address plan's DNS (Sync now): the zone list, and every zone whose records changed reloaded under the running BIND |
| `common/` | Helpers shared by these files |
| `links/` | Linked zones: zones another DNS server answers (2.1.4.19, 1.4.1.14) |
| `ad_zone/` | Same-domain mode: fabric's records in AD's zone, through the DC's publisher (1.4.1.15) |
| `split/` | Split DNS: a record answering one VLAN alone (2.1.4.16) |
| `changed_names.py` | The names whose records an apply or Sync now is about to change, so the filtering resolver forgets them (2.1.10.46) |
