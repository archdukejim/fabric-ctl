from fabriclib.keycloak.quote import q
from fabriclib.keycloak.step import step

LDAP_MAPPER = "org.keycloak.storage.ldap.mappers.LDAPStorageMapper"
NAME = "fabric rekey pending"
ATTRIBUTE, USER_ATTRIBUTE = "fabricRekeyPending", "fabric_rekey_pending"


def ensure_rekey_mapper(kc, realm, ldap_id, writable=True):
    """Purpose: the directory's mark on a person carried with their password's hash (fabricRekeyPending), read by
             Keycloak as the user attribute fabric's sign-in step looks for, and removed in the directory when the
             step removes it (manual 1.3.7.16.3). Always read from the directory: the mark is the directory's.
    Inputs:  kc — Admin; realm — realm name; ldap_id — the directory link's id (ensure_ldap_federation);
             writable — False where the link is read-only (a child site): the step cannot remove the mark there.
    Returns: None.
    Fails:   SystemExit from Admin.call.
    Feeds:   configure_keycloak."""
    config = {"ldap.attribute": [ATTRIBUTE], "user.model.attribute": [USER_ATTRIBUTE],
              "read.only": ["false" if writable else "true"], "always.read.value.from.ldap": ["true"],
              "is.mandatory.in.ldap": ["false"], "is.binary.attribute": ["false"]}
    _, mappers = kc.call("GET", f"/{q(realm)}/components?parent={ldap_id}&type={q(LDAP_MAPPER)}")
    mapper = next((m for m in mappers if m.get("name") == NAME), None)
    if mapper is None:
        kc.call("POST", f"/{q(realm)}/components", {
            "name": NAME, "providerId": "user-attribute-ldap-mapper", "providerType": LDAP_MAPPER,
            "parentId": ldap_id, "config": config})
        return step("created the mapper for carried people's Kerberos keys")
    if any(mapper.get("config", {}).get(k) != val for k, val in config.items()):
        mapper["config"] = {**mapper.get("config", {}), **config}
        kc.call("PUT", f"/{q(realm)}/components/{mapper['id']}", mapper)
        step("updated the mapper for carried people's Kerberos keys")
