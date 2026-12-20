# tests/dns/links

Linked zones (decision 2.1.4.19, manual [1.4.1.14](../../../docs/volume_1_description_and_architecture/1.4.1-dns-architecture.md#14114-linked-zones-a-zone-another-dns-server-answers-0104)): pure logic, no container. All run in the `zone` suite; `tests/zones/links.py` asks real servers.

| File | What |
|---|---|
| `link_rules_test.py` | A link as given made whole, each refusal of 1.4.1.14, the settings checked at a render, the zone that hands each link out and the list as shown. In the `zone` suite |
| `ask_soa_test.py` | A server asked whether it holds its zone, against a stand-in on a local port: each answer it can give, and the warning said of it. In the `zone` suite |
| `link_collisions_test.py` | No reverse zone generated for a linked one, a record and an app's name there refused, the address plan's names there left out. In the `zone` suite |
| `run_zone_link_command_test.py` | `fabricctl zone-link` applies at once, not with `--no-apply`; a failed apply is an error. In the `zone` suite |
