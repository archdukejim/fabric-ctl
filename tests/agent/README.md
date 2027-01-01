# tests/agent

fabric-agent's own units with no container, run with the `deploy` suite. Against the real agent: `tests/webui/`, `tests/zones/run.py`.

| File | What |
|---|---|
| `pending_store_test.py` | A held change done with a warning says it on its row of the Review, and DNS' Apply says a failed resolver flush on its last row (2.1.4.9); without one the row stays empty. Pure: the routes and `apply_dns` stood in for |
| `pending_signin_test.py` | The sign-in suffixes as a held change (1.6.3.21): its page, sentence, thing and permission, the route's body, the apply after it, and the rule the three ways in share |
| `post_backup_test.py` | The backup changes' logic: every route refuses a non-Domain Admin first; jobs never hold the key; each refusal starts nothing. The work stood in for |
| `post_upload_test.py` | A bundle's upload: chunked or sized, renamed only once whole; every refusal leaves no file. Real files, the bundle's check stood in for |
| `authorize_client_test.py` | A client's call decided: the order of the checks, each refusal's status, the limit, the address for the audit line. The token's check and the directory stood in for |
| `post_apps_test.py` | The Proxied apps routes on a settings dict: add, change, remove saved and audited; each refusal saves nothing; the routes' permissions |
| `check_app_change_test.py` | A proxied app's change checked: merged over the stored one, a custom section by Domain Admins only, fabriclib's refusals |
| `pending_apps_test.py` | The Proxied apps page's held changes: routes, sentences, keys, the check when held, the Apply (stood in for) |
| `pending_links_test.py` | A linked zone's change held for DNS' Apply (1.4.1.14): its page, sentence, thing and old values, its permissions, refused when held; DNS' Apply naming the resolver. In the `deploy` suite |
