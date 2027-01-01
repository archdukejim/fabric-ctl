# tests/clients

The API for other products (manual 1.3.3.3): the unit tests of `src/fabriclib/clients`. The command against a real
Keycloak and DC is `tests/keycloak/client_command.py`; the account and the grant check in a real DC are
`tests/samba/grants.py`; the door in the real web control and fabric-agent is `tests/webui/test_container.py`.

| File | What |
|---|---|
| `_checks.py` | What these tests share: the path, a counting check, a refusal's message |
| `client_names_test.py` | A client's names, and each name refused |
| `client_routes_test.py` | Every marked route, every kind of route never a client's, the body rule, the list a product reads |
| `client_roles_test.py` | The roles a client may hold; every bundle and every other permission refused |
| `call_limit_test.py` | 120 calls a minute for each client, the minute sliding |
| `write_client_secret_test.py` | The secret's file and folder, their modes, a rotation |
| `verify_client_token_test.py` | A client's token with a real RS256 signature, and each token that must not pass as one |
