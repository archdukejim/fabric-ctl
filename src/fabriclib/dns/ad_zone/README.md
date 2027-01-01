# fabriclib/dns/ad_zone

Same-domain mode: fabric's records of the domain's own zone are kept in AD's zone, written there by the publisher in
the DC (manual [1.4.1.15](../../../../docs/volume_1_description_and_architecture/1.4.1-dns-architecture.md)).

| File | What |
|---|---|
| `zone_request.py` | One operation of the DC's publisher (`zone_tool.py`), the request on stdin |
