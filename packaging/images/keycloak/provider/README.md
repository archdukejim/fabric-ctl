# packaging/images/keycloak/provider

fabric's sign-in step for Keycloak (manual 1.3.7.16.3), compiled in the image's first stage by `javac` against
Keycloak's own jars (no build tool, no dependency of its own) and put in `/opt/keycloak/providers/` before
`kc.sh build`.

| File | What |
|---|---|
| `FabricPasswordForm.java` | Keycloak's user-name-and-password step, which also sets a marked person's password again from what they typed, once, so the directory makes their Kerberos keys |
| `FabricPasswordFormFactory.java` | Its factory: the provider id `fabric-username-password-form`, as `fabriclib/keycloak/ensure_signin_flows.py` names it |
| `AuthenticatorFactory.service` | Names the factory to Keycloak; in the jar as `META-INF/services/org.keycloak.authentication.AuthenticatorFactory` |
