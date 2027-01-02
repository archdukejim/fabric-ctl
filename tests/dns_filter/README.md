# tests/dns_filter

The DNS filter's units with no container, run with the `zone` suite. Against a real resolver: `tests/zones/run.py`, `tests/resolver/`.

| File | What |
|---|---|
| `flush_published_names_test.py` | The filtering resolver forgets the names fabric published (2.1.10.46): flushname for each (every view), flushtree for a zone flushed whole, nothing with the resolver off or nothing changed; a refusal or a resolver not answering said, never raised |
| `blocked_parents_test.py` | The warning that a list blocks a domain above fabric's own (1.12.3.NEW-parent-blocked): which domains are asked; a list's block named, the owner's allow and own block no warning, AdGuard not answering said |
