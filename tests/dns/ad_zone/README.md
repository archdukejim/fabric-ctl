# tests/dns/ad_zone

Same-domain mode's publish step on fabric's side (manual
[1.4.1.15](../../../docs/volume_1_description_and_architecture/1.4.1-dns-architecture.md)): pure logic. The publisher
in the DC is tested against a real DC in [tests/samba](../../samba/README.md) (`publish_zone.py`).

| File | What |
|---|---|
| `wanted_records_test.py` | The records wanted in the domain's zone match what `zone.j2` renders for the same settings, type by type, delegations and glue included; the SOA and the zone's own NS left out. In the `zone` suite |
| `publish_ad_zone_test.py` | The publish step: nothing in apart mode; the request sent; the resolver flushed; a clash refused by name, the rest published. In the `zone` suite |
