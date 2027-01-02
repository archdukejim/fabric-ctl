# fabriclib/clients

The API for other products (manual 1.3.3.3; decision 2.1.3.9): a product that builds on fabric is a **client**, a
Keycloak client with a service account and an account in the directory's `OU=service-accounts`, calling fabric-agent's
routes at `/api/v1/` on the console's name. These functions make and remove clients, say what a client may call, and
check its token for fabric-agent. The account's own code runs inside the DC (`src/containers/samba/client_tool.py`);
the door is `src/webui/routes/api_call.py`; fabric-agent's decision is `src/agent/authorize_client.py`.

| File | What |
|---|---|
| `__init__.py` | Package marker |
| `client_names.py` | A client's names: `client-<name>` in Keycloak and the directory, `client:<name>` as a caller; the names refused |
| `client_routes.py` | The routes marked for clients, what a marked route still refuses by its body, the list a product reads, the permissions a client can use |
| `client_roles.py` | The roles a client may be given: single permissions its routes need, never a bundle |
| `call_limit.py` | The calls a minute each client is held to (120), counted in fabric-agent's memory |
| `verify_client_token.py` | fabric-agent: a client's access token verified, apart from a person's; its name and permissions |
| `client_known.py` | Whether the directory still has a client, asked at every call |
| `client_request.py` | One operation on the clients' accounts inside the DC |
| `add_client.py` | A client made: its account, then its Keycloak client with its roles; nothing left half made |
| `list_clients.py` | The clients with their roles and groups, and what is missing when only one side has one |
| `rotate_client.py` | A client's secret made again by Keycloak |
| `remove_client.py` | A client gone at once: from the directory first, then from Keycloak |
| `write_client_secret.py` | A secret written to a file root alone reads, never printed |
| `run_client_command.py` | `fabricctl client add \| list \| show \| rotate \| remove` |
