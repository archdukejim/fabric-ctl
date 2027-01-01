# tests/dns/ad_zone

Same-domain mode's publish step on fabric's side (manual
[1.4.1.15](../../../docs/volume_1_description_and_architecture/1.4.1-dns-architecture.md)): pure logic. The publisher
in the DC is tested against a real DC in [tests/samba](../../samba/README.md) (`publish_zone.py`).

| File | What |
|---|---|
| `wanted_records_test.py` | The records wanted in the domain's zone match what `zone.j2` renders for the same settings, type by type, delegations and glue included; the SOA and the zone's own NS left out. In the `zone` suite |
| `challenge_zones_test.py` | Certificates by DNS in the mode (1.4.1.15.4): the zone of each challenge name, what a key, an ACL and a record may not be on the domain, the zones that have a file (`dns/file_zones`), and BIND's zone list and views as rendered. In the `zone` suite |
| `refuse_held_name_test.py` | A record refused as it is added or renamed: a joined machine's name, one AD holds, the domain's own name with a type the DC keeps, a challenge name; nothing in apart mode. In the `zone` suite |
| `ad_zone_status_test.py` | The domain's zone's status line in the mode: in sync, out of sync naming what waits, unreachable. In the `zone` suite |
| `publish_ad_zone_test.py` | The publish step: nothing in apart mode; the request sent; the resolver flushed; a clash refused by name, the rest published. In the `zone` suite |
