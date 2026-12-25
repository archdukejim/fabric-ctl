# tests/menu

The setup menu (`src/fabriclib/menu`): its questions, with the terminal and the settings stood in for. Pure; no container.

| File | What |
|---|---|
| `edit_dns_zone_test.py` | The zone editor and split DNS by zone (2.1.4.18, 1.4.1.13): a new record asked no networks; a zone mapped or split says so and names the console for its networks and splits; a plain zone says nothing. In the `zone` suite |
| `edit_signin_suffix_test.py` | The Sign-in Suffix screen (1.6.3.21): each choice reaches the command's unit, a refusal is shown and changes nothing, the working copy follows what was saved |
