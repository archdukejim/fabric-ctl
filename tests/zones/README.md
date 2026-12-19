# tests/zones

Zones added and removed in seconds (manual [1.4.1.3](../../docs/volume_1_description_and_architecture/1.4.1-dns-architecture.md#1413-zones-added-and-removed-in-the-console-070),
decision 2.1.4.5) with real containers.

| File | What |
|---|---|
| `run.py` | The routes' permissions and the resolver's forward list; then fabric's BIND image run from the configuration fabric renders and the DNS filter's resolver from deploy_resolver's, the code run from an installed-looking tree: BIND down refused; a zone added through fabric-agent (POST /v1/zones) served by BIND and resolved through the resolver in seconds, audited; each refused name (the site's domain, the DHCP and AD zones, a reverse zone, an existing one, not a name, a public name without the tick); the rollback when the resolver cannot reload; removal refused while a TSIG key names the zone, without the name typed again, for the site's own or an unknown zone; removal dropping the zone from BIND and the resolver with its file, its records kept in the audit log; the menu's add and remove reaching the same units; Sync now's quick path (`publish_plan_records`, manual 1.10.4.28): a new reverse zone and names published, a reloaded reverse zone keeping Kea's PTR, nothing restarted, a second run changing nothing, a settings refusal changing nothing |
| `links.py` | Linked zones (1.4.1.14, 2.1.4.19), called by `run.py` with its harness: two more BIND servers on a network of their own, linked through the agent, the command and the menu; names, a zone under, reverse zones, split networks and client groups, the referral, a server down, every refusal, and the files as before once unlinked |
