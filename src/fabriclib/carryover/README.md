# fabriclib/carryover

The carry-over: what an old install held, taken into a new one of another AD domain, part by part, from a backup
bundle (manual [1.3.7.16](../../../docs/volume_1_description_and_architecture/1.3.7-backups.md) and
`1.3.7.17`; decision `2.1.3.13`). Each part leaves what is here already and lists it.

| File | What |
|---|---|
| `__init__.py` | Package marker |
| `carried_settings.py` | The source's settings without the permanent ones, the host's own and the `dns` part's |
| `carry_dns.py` | The `dns` part on a set-up install: merged, saved, applied; put back when the apply refuses |
| `carry_machines.py` | The `machines` part: the old domain's joined machines that this domain does not have, listed as still to join; nothing is made |
| `carry_people.py` | The `people` part on a set-up install: the bundle's people file, from RAM to the new DC on stdin |
| `carry_plan.py` | The `plan` part on a set-up install: the old site's address plan added to this site's in one checked change, then applied |
| `carry_realm.py` | The `signin` part on a set-up install: this install's realm replaced by the old one's, whole, then converged |
| `carry_record.py` | `carry-over.json`: each part's last run, in the work folder before setup, then in fabric's config |
| `carry_status.py` | What the carry-over did here and left, for the console's Backups page: each part's last run in order, counts in place of the carried entries, no path |
| `carry_request.py` | One operation of the DC's `carry_tool.py`, the request on stdin |
| `check_source.py` | Whether a file is a source: a whole bundle of this release or later, not of this same domain |
| `dump_machines.py` | The joined machines written into a bundle's `directory` section for that part: names, no secret, fabric's own hosts left out |
| `dump_people.py` | The people file a bundle's `directory` section gains, read from the running DC; the settings' own groups |
| `dump_plan.py` | The plan file a bundle's `directory` section gains: the site's address plan, read from the running DC |
| `dump_themes.py` | Every theme in fabric's own database, for a bundle |
| `carry_themes.py` | Those themes saved here, with the `signin` part |
| `dump_realm.py` | The realm file a bundle's `signin` section gains: Keycloak's own export without users, made beside the running server |
| `merge_dns.py` | The `dns` part as a change to the settings: what is added, what is left and why |
| `parts.py` | The parts, where each runs, and the settings never carried |
| `place_ca.py` | The `pki` part: the old CA unpacked, checked against the manifest and put in place before setup |
| `plan_changes.py` | The `plan` part as one change to this site's plan: each entry checked by the plan's own rules, what is added, what is left and why |
| `place_radius_secrets.py` | With the `settings` part: each carried RADIUS client's shared secret put into fabric's secrets before setup, so access points keep working |
| `plan_carry_over.py` | What each part would do here, with nothing changed |
| `read_source.py` | The source's `vars.yaml` and fabric's own secrets, read in RAM |
| `carry_over.py` | The carry-over from one file: the source checked and opened, the plan shown, each part run in order, recorded and audited; the command and setup both call it |
| `run_carry_over_command.py` | `fabricctl carry-over plan\|run\|status`: routes, asks and prints |
| `write_settings_file.py` | The `settings` part: the settings file setup is run with |
