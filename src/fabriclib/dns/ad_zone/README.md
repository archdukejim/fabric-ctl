# fabriclib/dns/ad_zone

Same-domain mode: fabric's records of the domain's own zone are kept in AD's zone, written there by the publisher in
the DC (manual [1.4.1.15](../../../../docs/volume_1_description_and_architecture/1.4.1-dns-architecture.md)).

| File | What |
|---|---|
| `errors.py` | `NotAllPublished`: the publish step left out the names a joined machine or AD already holds |
| `challenge_zones.py` | The zone of BIND's own for each challenge name a key may prove (1.4.1.15.4): AD's zone takes no TSIG update |
| `check_domain_keys.py` | What a key or ACL may not have on the domain in the mode (any name, every challenge name), and the `_acme-challenge` label refused in its records |
| `refuse_held_name.py` | A record of the domain refused as it is added or renamed when its name is a joined machine's, AD's, the domain's own with a type the DC keeps, or a challenge name |
| `ad_zone_status.py` | Whether the directory holds every record of the settings as set: the zone page's and the editor's status line in the mode |
| `zone_request.py` | One operation of the DC's publisher (`zone_tool.py`), the request on stdin |
| `wanted_records.py` | The records fabric wants in the domain's zone, from the settings: what `zone.j2` writes into the zone's file in apart mode, without the SOA and the zone's own NS |
| `publish_ad_zone.py` | The publish step of same-domain mode: the wanted records sent to the DC, the resolver's names flushed, every clash named; nothing in apart mode |
