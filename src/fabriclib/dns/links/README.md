# fabriclib/dns/links

Linked zones: zones another DNS server answers, without federation (decision 2.1.4.19, manual [1.4.1.14](../../../../docs/volume_1_description_and_architecture/1.4.1-dns-architecture.md#14114-linked-zones-a-zone-another-dns-server-answers-0104)).

| File | What |
|---|---|
| `add_link.py` | Link a zone: checked, saved, audited, its servers asked |
| `edit_link.py` | Change a link's servers or port |
| `remove_link.py` | Remove a link |
| `list_links.py` | The links as shown: each with who can resolve it |
| `run_zone_link_command.py` | `fabricctl zone-link list, add, remove` |
| `check_new_link.py` | A new link checked against the settings, nothing saved |
| `check_edited_link.py` | A link's new servers checked, nothing saved |
| `check_links.py` | The settings' links checked at every render, a vars file written by hand too |
| `read_link.py` | One link as given, made whole: its name, one or two IPv4 addresses, its port |
| `linked_zones.py` | The settings' links, each made whole |
| `link_for_name.py` | The link a name is in, or none |
| `refuse_linked_name.py` | A record at or under a link refused |
| `link_refused.py` | Why a zone cannot be linked beside what fabric answers |
| `server_refused.py` | Why an address cannot be a linked server |
| `links_need_filter.py` | A link refused with the DNS filter off |
| `served_zones.py` | The zones this fabric answers, with what each is |
| `generated_reverse_zones.py` | The reverse zones fabric generates now |
| `names_under.py` | The records fabric has at or under a zone |
| `closest_zone.py` | The zone here that hands a link out |
| `link_delegations.py` | What each zone's file delegates (NS and glue) |
| `changed_links.py` | The links the deployed resolver does not forward as the settings say |
| `ask_soa.py` | One server asked for a zone's SOA |
| `link_warnings.py` | The servers that do not answer for their zones, as warnings |
