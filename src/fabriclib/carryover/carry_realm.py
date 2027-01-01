import json
import os
import shutil
import tempfile

from fabriclib.backup.backup_plan import DUMPS
from fabriclib.backup.open_section import open_section
from fabriclib.carryover.dump_people import FOLDER
from fabriclib.carryover.dump_realm import NAME
from fabriclib.common.errors import ValidationError
from fabriclib.keycloak.configure_keycloak import configure_keycloak
from fabriclib.keycloak.keycloak_admin import keycloak_admin
from fabriclib.keycloak.quote import q
from fabriclib.secrets.load_secrets import load_secrets

PACKED = os.path.join(DUMPS, "signin", FOLDER, NAME).lstrip("/")        # as the signin section packs it
# the clients every realm has: Keycloak's own, not named in a plan
KEYCLOAK_CLIENTS = ("account", "account-console", "admin-cli", "broker", "realm-management",
                    "security-admin-console")
DIRECTORY_LINK = "org.keycloak.storage.UserStorageProvider"
SECOND_FACTORS = ("second factors (authenticator apps, passkeys)",
                  "never carried: each person enrols again at their next sign-in")


def _read(path, identity, scratch_root):
    """Purpose: the bundle's realm file, unpacked into RAM, read and removed.
    Inputs:  path — the bundle; identity — its private key; scratch_root — where the scratch folder is made.
    Returns: dict, Keycloak's export.
    Fails:   ValidationError: the bundle holds no realm file, a wrong key or a section cut short; OSError.
    Feeds:   carry_realm."""
    scratch = tempfile.mkdtemp(prefix="fabric-carry-over-", dir=scratch_root)
    try:
        try:
            open_section(path, "signin", identity, dest=scratch, only=[PACKED])
        except ValidationError as exc:
            raise ValidationError("the bundle holds no realm to carry (its Keycloak was not running when it was "
                                  f"made): {exc}") from None
        with open(os.path.join(scratch, PACKED)) as f:
            return json.load(f)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)


def _holds(data):
    """Purpose: what a realm's export brings, named for a plan.
    Inputs:  data — Keycloak's export.
    Returns: [str]: the realm, each client that is not Keycloak's own, each identity provider, each flow made by
             hand.
    Fails:   never.
    Feeds:   carry_realm."""
    out = [f"realm {data.get('realm')}: its settings, roles and signing keys"]
    out += [f"client {c.get('clientId')}" + (" (with its secret)" if c.get("secret") else "")
            for c in data.get("clients") or [] if c.get("clientId") not in KEYCLOAK_CLIENTS]
    out += [f"identity provider {i.get('alias')}" for i in data.get("identityProviders") or []]
    out += [f"sign-in flow {f.get('alias')}" for f in data.get("authenticationFlows") or []
            if f.get("topLevel") and not f.get("builtIn")]
    return out


def carry_realm(config_dir, v, path, identity, dry=False, admin=keycloak_admin, converge=configure_keycloak,
                secrets=load_secrets, scratch_root="/run"):
    """Purpose: the carry-over's `signin` part on a set-up install (manual 1.3.7.16.2 "Whole realm",
             1.3.7.NEW-file; spike Q21): this install's realm, which setup made and nobody has used, is replaced
             by the old install's whole realm without its users, then fabric's own convergence points it at this
             install: the directory link, the Kerberos settings and fabric's own clients' secrets become this
             install's. Every other client keeps its id and secret, and the realm its signing keys, so an app
             that signs people in through fabric needs no new settings. The old directory link's password is
             replaced in the file before Keycloak sees it. If Keycloak refuses the realm, this install's own is
             made again.
    Inputs:  config_dir — fabric's config folder (vars.yaml, the secrets); v — this install's vars; path — the
             bundle; identity — its private key; dry — True to change nothing; admin, converge, secrets —
             keycloak_admin, configure_keycloak and load_secrets (tests); scratch_root — where the scratch folder
             is made (tests).
    Returns: {"added": [str], "listed": [(what, why)]}.
    Fails:   ValidationError: no realm file in the bundle; a realm of another name than this install's; Keycloak
             not answering or refusing the realm ("this install's own realm was made again"); the convergence
             failing; OSError.
    Feeds:   carryover/run_carry_over_command, carryover/plan_carry_over."""
    data = _read(path, identity, scratch_root)
    realm = v.get("webui_realm") or v["domain"]
    if data.get("realm") != realm:
        raise ValidationError(f"the bundle's realm is {data.get('realm')}, and this install's is {realm}: a realm "
                              "is carried only under its own name (set up this install with the same domain)")
    out = {"added": _holds(data), "listed": [SECOND_FACTORS]}
    if dry:
        return out
    vars_path, secrets_path = os.path.join(config_dir, "vars.yaml"), os.path.join(config_dir, "fabric-secrets.yml")
    s = secrets(secrets_path, v)
    for link in (data.get("components") or {}).get(DIRECTORY_LINK) or []:
        if "bindCredential" in (link.get("config") or {}):
            link["config"]["bindCredential"] = [s["ad_keycloak_password"]]      # the old domain's: never used
    try:
        kc, _ = admin(v, s)
        kc.call("DELETE", f"/{q(realm)}", allow=(404,))
        status, _ = kc.call("POST", "", data, allow=tuple(range(400, 600)))
        if status >= 400:
            converge(vars_path, secrets_path)
            raise ValidationError(f"Keycloak refused the carried realm (status {status}); this install's own "
                                  "realm was made again, and nothing is carried")
        converge(vars_path, secrets_path)
    except SystemExit as exc:
        raise ValidationError(f"Keycloak did not take the carried realm: {exc}. Run `sudo fabricctl "
                              "--keycloak-sync`, then `sudo fabricctl doctor`") from None
    return out
