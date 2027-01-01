"""Spike Q21: Keycloak's whole realm carried without its users (manual 1.3.7.16.2: "to prove on real containers").
Run as root on a set-up install (the sandbox's box), where fabric's own Keycloak and Postgres run:
    python3 q21.py export      what `kc.sh export --users skip` gives while Keycloak runs, and what the admin API's
                               partial export masks
    python3 q21.py roundtrip   the realm deleted and made again from the export, then fabric's own convergence:
                               do a client's secret, an identity provider's secret, the signing keys, a flow made
                               by hand and the sign-in survive?
It prints findings only: lengths and yes/no, never a secret. It changes the install's realm (roundtrip): a sandbox
only."""
import json
import subprocess
import sys
import time

sys.path[0:0] = ["/opt/fabric/lib", "/opt/fabric/lib/webui"]
from fabriclib.common.load_vars import load_vars  # noqa: E402
from fabriclib.keycloak.keycloak_admin import keycloak_admin  # noqa: E402
from fabriclib.secrets.load_secrets import load_secrets  # noqa: E402

FILE = "/run/q21-realm.json"
MASK = "**********"
KNOWN = "q21-known-client-secret-0123456789"
IDP = "q21-known-idp-secret-0123456789"


def say(what, value):
    print(f"{what}: {value}", flush=True)


def kc_export(realm):
    """`kc.sh export` inside the running container (read-only root, /tmp a 64 MB tmpfs); the file read back over
    stdout, never docker cp (which does not see a tmpfs). `--users skip` is refused with `--file` (found here), so
    the export goes to a folder."""
    # beside the running server the export's own management interface must take another port (9000 is taken:
    # "Unable to start the management interface", found here); without --optimized it rebuilds, which the
    # read-only root refuses
    for extra in (["--optimized"],):
        started = time.time()
        res = subprocess.run(["docker", "exec", "-e", "KC_HTTP_MANAGEMENT_PORT=9009", "keycloak",
                              "/opt/keycloak/bin/kc.sh", "export", *extra,
                              "--realm", realm, "--users", "skip", "--dir", "/tmp/q21"],
                             capture_output=True, text=True)
        say(f"kc.sh export {' '.join(extra) or '(no --optimized)'}",
            f"exit {res.returncode} in {time.time() - started:.0f} s")
        if res.returncode == 0:
            break
        say("  its last lines", (res.stdout + res.stderr).strip().splitlines()[-6:])
    else:
        return None
    say("  the folder holds", subprocess.run(["docker", "exec", "keycloak", "ls", "-l", "/tmp/q21"],
                                           capture_output=True, text=True).stdout.splitlines())
    out = subprocess.run(["docker", "exec", "keycloak", "cat", f"/tmp/q21/{realm}-realm.json"], capture_output=True)
    subprocess.run(["docker", "exec", "keycloak", "rm", "-rf", "/tmp/q21"])
    with open(FILE, "wb") as f:
        f.write(out.stdout)
    return json.loads(out.stdout)


def describe(name, realm):
    """What an export holds, by presence and count."""
    clients = realm.get("clients") or []
    comps = realm.get("components") or {}
    keys = comps.get("org.keycloak.keys.KeyProvider") or []
    ldap = comps.get("org.keycloak.storage.UserStorageProvider") or []
    say(f"{name}: size", f"{len(json.dumps(realm))} bytes; top-level keys {len(realm)}")
    say(f"{name}: clients", f"{len(clients)}; with a secret {sum(1 for c in clients if c.get('secret'))}; "
        f"masked {sum(1 for c in clients if c.get('secret') == MASK)}")
    say(f"{name}: users in it", len(realm.get("users") or []))
    say(f"{name}: key providers", [(k.get("providerId"), "private key " + (
        "masked" if (k.get("config") or {}).get("privateKey") == [MASK]
        else "present" if (k.get("config") or {}).get("privateKey") or (k.get("config") or {}).get("secret")
        else "absent")) for k in keys])
    say(f"{name}: directory links", [(c.get("name"), "bind password " + (
        "masked" if (c.get("config") or {}).get("bindCredential") == [MASK] else "present"),
        (c.get("config") or {}).get("usersDn")) for c in ldap])
    say(f"{name}: identity providers", [(i.get("alias"), "secret " + (
        "masked" if (i.get("config") or {}).get("clientSecret") == MASK else "present"))
        for i in realm.get("identityProviders") or []])
    say(f"{name}: flows / roles / groups / required actions",
        (len(realm.get("authenticationFlows") or []), len((realm.get("roles") or {}).get("realm") or []),
         len(realm.get("groups") or []), len(realm.get("requiredActions") or [])))


def by_hand(kc, realm):
    """What an admin made by hand in Keycloak's own console: a client with a known secret, an identity provider, a
    flow."""
    kc.call("POST", f"/{realm}/clients", {"clientId": "q21-app", "secret": KNOWN, "publicClient": False,
                                          "redirectUris": ["https://q21.example/cb"], "protocol": "openid-connect"},
            allow=(409,))
    kc.call("POST", f"/{realm}/identity-provider/instances",
            {"alias": "q21-idp", "providerId": "oidc", "enabled": False,
             "config": {"clientId": "x", "clientSecret": IDP, "authorizationUrl": "https://idp.example/a",
                        "tokenUrl": "https://idp.example/t"}}, allow=(409,))
    kc.call("POST", f"/{realm}/authentication/flows",
            {"alias": "q21-flow", "providerId": "basic-flow", "topLevel": True, "builtIn": False}, allow=(409,))


def state(kc, realm):
    """What must survive: the hand-made client's secret, the flow, the provider, the signing keys, fabric's own
    client."""
    _, clients = kc.call("GET", f"/{realm}/clients?clientId=q21-app")
    secret = kc.call("GET", f"/{realm}/clients/{clients[0]['id']}/client-secret")[1].get("value") if clients else None
    _, flows = kc.call("GET", f"/{realm}/authentication/flows")
    status, _ = kc.call("GET", f"/{realm}/identity-provider/instances/q21-idp", allow=(404,))
    _, keys = kc.call("GET", f"/{realm}/keys")
    _, webui = kc.call("GET", f"/{realm}/clients?clientId=fabric-webui")
    web_secret = kc.call("GET", f"/{realm}/clients/{webui[0]['id']}/client-secret")[1].get("value") if webui else None
    _, users = kc.call("GET", f"/{realm}/users/count")
    return {"client secret is the known one": secret == KNOWN,
            "flow made by hand": any(f.get("alias") == "q21-flow" for f in flows),
            "identity provider": status == 200,
            "signing key ids": sorted(k.get("kid") for k in keys.get("keys") or [] if k.get("kid")),
            "fabric-webui's secret (length)": len(web_secret or ""), "_web": web_secret, "users": users}


def main():
    v, s = load_vars(), load_secrets()
    kc, realm = keycloak_admin(v, s)
    by_hand(kc, realm)
    whole = kc_export(realm)
    if whole is None:
        return 1
    describe("kc.sh export", whole)
    _, partial = kc.call("POST", f"/{realm}/partial-export?exportClients=true&exportGroupsAndRoles=true")
    describe("admin API partial export", partial)
    if sys.argv[1:] != ["roundtrip"]:
        return 0
    before = state(kc, realm)
    say("before", {k: x for k, x in before.items() if not k.startswith("_")})
    kc.call("DELETE", f"/{realm}")
    status, payload = kc.call("POST", "", whole, allow=tuple(range(400, 600)))
    say("the realm made again from the export (POST /admin/realms)", f"{status} {str(payload)[:300]}")
    if status >= 400:
        return 1
    after = state(kc, realm)
    say("after the import, before fabric's convergence", {k: x for k, x in after.items() if not k.startswith("_")})
    res = subprocess.run(["fabricctl", "--keycloak-sync"], capture_output=True, text=True)
    say("fabricctl --keycloak-sync", f"exit {res.returncode}: {(res.stdout + res.stderr).strip().splitlines()[-2:]}")
    last = state(kc, realm)
    say("after fabric's convergence", {k: x for k, x in last.items() if not k.startswith("_")})
    say("the same signing keys", before["signing key ids"] == last["signing key ids"])
    say("fabric-webui's secret unchanged", before["_web"] == last["_web"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
