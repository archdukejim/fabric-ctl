import base64
import hashlib
import re


def cert_fingerprint(pem):
    """Purpose: a certificate's SHA-256 fingerprint, from its PEM text alone (no openssl: a bundle's manifest is
             written and checked where none may be at hand).
    Inputs:  pem — str holding at least one PEM certificate; the first is read.
    Returns: "AA:BB:…" (upper-case hex, as describe_cert's "sha256"), or "" when the text holds no certificate.
    Fails:   never.
    Feeds:   backup/make_backup (the manifest's ca_fingerprint), carryover/place_ca."""
    found = re.search(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", pem or "", re.S)
    if not found:
        return ""
    try:
        digest = hashlib.sha256(base64.b64decode("".join(found.group(1).split()), validate=True)).hexdigest()
    except ValueError:
        return ""
    return ":".join(digest[i:i + 2] for i in range(0, 64, 2)).upper()
