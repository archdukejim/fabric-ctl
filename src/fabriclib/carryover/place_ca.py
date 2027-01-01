import os
import shutil
import tempfile

from fabriclib.backup.open_section import open_section
from fabriclib.common.errors import ValidationError
from fabriclib.pki.common.cert_fingerprint import cert_fingerprint
from fabriclib.secrets.save_secrets import save_secrets


def place_ca(base, config_dir, path, identity, manifest, old_secrets):
    """Purpose: the carry-over's `pki` part from a bundle (manual 1.3.7.16.2, 1.3.7.NEW-file): the old install's CA put
             in place whole before setup (its root and intermediate keys, its database with every certificate it
             issued and every ACME account), and the CA's password in fabric's secrets file, so setup's `pki` step
             finds a CA and keeps it. Unpacked beside its place, checked, then moved in: a CA that fails a check
             never stands in the install.
    Inputs:  base — this install's root; config_dir — fabric's config folder (made); path — the bundle;
             identity — its private key; manifest — its manifest (base, ca_fingerprint); old_secrets — the
             source's own secrets (ca_password).
    Returns: {"fingerprint": the root's, "state": "placed"}, or "same" when this install's CA is that CA already
             (a second run).
    Fails:   ValidationError, nothing changed: a CA of another root is here already (certificates were issued
             under it); the bundle holds no CA, no fingerprint or no CA password; the unpacked root is not the
             manifest's; from open_section; OSError.
    Feeds:   carryover/run_carry_over_command."""
    want = str(manifest.get("ca_fingerprint") or "")
    place = os.path.join(base, "stepca")
    root = os.path.join("data", "certs", "root_ca.crt")
    if os.path.exists(os.path.join(place, "data", "config", "ca.json")):
        with open(os.path.join(place, root)) as f:
            here = cert_fingerprint(f.read())
        if want and here == want:
            return {"fingerprint": here, "state": "same"}
        raise ValidationError(f"this install has a CA already (root {here or 'unreadable'}), and certificates were "
                              "issued under it: a CA is carried only before setup makes one. Uninstall, install "
                              "the package, and run the carry-over before setup")
    if not want:
        raise ValidationError("the bundle's manifest names no CA (ca_fingerprint): the old install had none")
    if not (old_secrets or {}).get("ca_password"):
        raise ValidationError("the bundle holds no CA password (fabric's own secrets were not in it): the CA's "
                              "keys could not be opened by the new install")
    if os.path.isdir(place) and os.listdir(place):
        raise ValidationError(f"{place} is not empty and holds no CA: move it away first")
    os.makedirs(base, exist_ok=True)
    scratch = tempfile.mkdtemp(prefix=".carry-over-", dir=base)
    try:
        member = os.path.join(str(manifest.get("base") or base).strip("/"), "stepca")
        open_section(path, "pki", identity, dest=scratch, only=[member])
        unpacked = os.path.join(scratch, member)
        try:
            with open(os.path.join(unpacked, root)) as f:
                found = cert_fingerprint(f.read())
        except OSError:
            found = ""
        if found != want:
            raise ValidationError(f"the bundle's CA has the root {found or '(none)'}, not the one its manifest "
                                  f"names ({want}): the bundle is not as it was made, and nothing was placed")
        if os.path.isdir(place):
            os.rmdir(place)
        os.replace(unpacked, place)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
    os.makedirs(config_dir, mode=0o700, exist_ok=True)
    save_secrets({"ca_password": old_secrets["ca_password"]}, os.path.join(config_dir, "fabric-secrets.yml"))
    return {"fingerprint": want, "state": "placed"}
