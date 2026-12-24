# tests/keycloak

| File | What |
|---|---|
| `run.py` | `keycloak_bootstrap.py` against a real Keycloak and a real Samba AD DC (fabric's image, converged by fabric), twice (idempotent); the admin API's view (AD federation over verified LDAPS, groups, the web UI client, fabric's sign-in flows, Kerberos and passkey settings); a browser sign-in by the first admin with fabric's one-time password (a new password that lands in AD); raising the admin tools to TOTP; Kerberos sign-in from a domain client (and its CNAME name, its fallback, off); passkeys and `any`; refusals: a disabled person, a person outside the site's groups (2.1.6.14), an unregistered redirect URI, a missing or wrong second factor; `fabricctl sso` |
| `sso_command.py` | `fabricctl sso` in its own process: each `--json` answer parsed, a person signed in with the parsed values, every refusal with stdout empty, the text output as it was before `--json`, Keycloak stopped |
| `client_command.py` | `fabricctl client` in its own process against the suite's Keycloak and DC: a client made, its real client-credentials token decided as fabric-agent decides it, every refusal with nothing made, a rotation, a removal while its token still runs, Keycloak stopped |
| `soft_passkey.py` | A software passkey (ES256, user verification, attestation none) for Keycloak's WebAuthn forms |
