# spikes/keycloak-realm

Spike Q21 (manual `2.3.6.NEW-q21-realm`): Keycloak's whole realm carried without its users, on a set-up sandbox
install. Throwaway: its outcome is in the manual, and the carry-over's `signin` part is built from it
(`src/fabriclib/carryover/dump_realm.py`, `carry_realm.py`).

| File | What |
|---|---|
| `q21.py` | `export`: what `kc.sh export --users skip` gives beside the running server, against the admin API's partial export. `roundtrip`: the realm deleted, made again from the export, converged; what survives |
