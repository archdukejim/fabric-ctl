# tests/theme

| File | What |
|---|---|
| `theme_test.py` | `fabriclib/theme/` (1.8.6.16), run with the `webui` suite, no containers: every palette readable in both modes, each rule against the approved mockup's own results, a colour set apart and followed again, a pair fixed, each refusal |
| `kept_test.py` | fabric's own database and the themes in it (1.9.8.16), with a real Postgres: made, upgraded, refused; fabric-agent's routes; the served pages; Postgres stopped; a dump restored; a carry-over |
| `cases.json` | 60 runs of edits and the colours the approved mockup gave for each |
