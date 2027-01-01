# tests/dns

| File | What |
|---|---|
| `freeze_and_install_test.py` | A zone put in place under a running BIND about to restart (`dns/freeze_and_install`, manual 1.4.1.5, 2.3.1.22): BIND's write after `rndc freeze` answered is waited for, so the new file stays; no wait without a journal newer than the file or for a static zone. rndc stood in for, BIND's late write simulated. In the `zone` suite |
| `zones_bind_lacks_test.py` | The zones a running BIND does not know though fabric has their files (`dns/zones_bind_lacks`, 2.3.10.11.16: a zone list installed by an apply that stopped before `rndc reconfig`): named in one call, journals and stray lines not taken; docker missing, BIND not answering or no zone files name none. docker exec stood in for; the `zones` suite asks a real BIND. In the `zone` suite |
| `set_negative_ttl_test.py` | The DHCP subzone, which fabric does not render again, given the 30 s negative-caching TTL of 2.1.4.9 (`dns/set_negative_ttl`): frozen, the SOA's minimum set and serial raised in fabric's one-line form and BIND's own, thawed; left alone when it has it; with BIND down only without a journal newer than the file; a refused thaw or an unreadable SOA said. rndc stood in for; the `kea` suite asks a real BIND. In the `zone` suite |
| `changed_names_test.py` | The names an apply or Sync now changes (`dns/changed_names`, 2.1.10.46): added, changed and removed named, the serial not; a new zone or a zone of many changes flushed whole. In the `zone` suite |
| `drop_previous_own_test.py` | A move and a rename leave no old address or name in the site's zone (`dns/common/drop_previous_own`, 1.4.1.8, 2.1.1.74): vars.yaml.j2 rendered for real, moved and renamed; an install that has been ready, one from before 0.9.2; `dns_fabric_own` refused when it is not fabric's list. In the `zone` suite |
| `record_aliases_test.py` | An A or AAAA record's aliases (`dns/record_aliases`, 2.1.4.14): chains, relative and absolute targets; another zone's name, a loop, a wildcard not; what `records_with_aliases` grants at a render (`dns/alias_grants`), the choices a key's names are picked from and the mode a key shows. In the `zone` suite |
| `edit_tsig_names_test.py` | A key's names edited (`dns/edit_tsig_names`, 2.1.4.13): added and removed one at a time, a record with its aliases whole, a Custom key's scope and types; every refusal of 1.4.1.9.3, nothing changed; a removed record dropped from an ACME key and a rename followed (2.1.4.12). In the `zone` suite |
| `split/` | Split DNS's tests (2.1.4.16): its own README |
| `links/` | Linked zones' tests (2.1.4.19): its own README |
| `ad_zone/` | Same-domain mode's publish step (1.4.1.15): its own README |
