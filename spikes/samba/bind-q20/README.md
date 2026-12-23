# spikes/samba/bind-q20

| File | What |
|---|---|
| `named.conf` | Same-domain mode as fabric's BIND would run it (Q20): the domain through DLZ, file zones beneath it, a split network's view |
| `db.acme`, `db.dhcp`, `db.sub` | Those file zones' starts: the ACME zone, DHCP's names, a zone added under the domain |
| `resolver.conf`, `db.split.rpz` | The resolver in front: the domain forwarded whole to BIND, and a split network's own answer |
| `db.chal` | The start of one challenge name's own zone (`_acme-challenge.web3.lan.test`, Q20.5) |
