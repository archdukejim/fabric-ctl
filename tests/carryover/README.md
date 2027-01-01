# tests/carryover

The carry-over's tests (`sudo tests/run-all.sh backup` runs them with the backup suite; manual
[1.3.7.16.5](../../docs/volume_1_description_and_architecture/1.3.7-backups.md)). Root, `age` and `zstd`, as the
backup suite.

| File | What |
|---|---|
| `carry_over_test.py` | A real bundle of an install in apart mode carried into a second one: the source's checks, what is read, the settings file, the CA put in place, the `dns` part with its apply and the DC stood in for, the `people` and `signin` parts with the DC and Keycloak stood in for (the real ones: `tests/samba/carry_people.py`, the sandbox's rebuild), the realm's export at bundle time, the record, the command and its refusals |
| `merge_dns_test.py` | The `dns` part as a change to the settings, without a host: what is added, what is listed and why, a second run |
