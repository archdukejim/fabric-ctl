# spikes/keycloak-rekey

Spike Q22 (manual `2.3.6.34`): a person carried with their password hash gets no Kerberos ticket until the password
is set again from itself. A sign-in step of fabric's own in Keycloak does it at the first sign-in. Throwaway: its
outcome is in the manual.

| File | What |
|---|---|
| `FabricPasswordForm.java` | The step: a subclass of Keycloak's user-name-and-password form that sets a marked person's password again from what they typed, once |
| `FabricPasswordFormFactory.java` | Its factory: the provider's id and name |
| `AuthenticatorFactory.service` | The service file that names the factory to Keycloak (put in the jar as `META-INF/services/org.keycloak.authentication.AuthenticatorFactory`) |
| `build.sh` | In the sandbox's box: compiles the step with a JDK image against Keycloak's own jars, and builds `fabric/keycloak:rekey` from fabric's Keycloak image |
| `q22.py` | `before`, `swap`, `mark`, `signin`, `after`: the findings, printed (never a secret) |
