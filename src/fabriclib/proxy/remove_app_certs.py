import os
import shutil

from fabriclib.common.errors import ValidationError
from fabriclib.pki.revoke_cert import revoke_cert


def _first_pem(path):
    """Purpose: the first certificate of a PEM file (the leaf of a fullchain.pem).
    Inputs:  path — the file.
    Returns: the PEM text, or "" when there is none.
    Fails:   never.
    Feeds:   remove_app_certs."""
    try:
        text = open(path).read()
    except OSError:
        return ""
    end = "-----END CERTIFICATE-----"
    i = text.find(end)
    return text[:i + len(end)] + "\n" if i >= 0 else ""


def remove_app_certs(v, base, keep, actor, source, revoke=revoke_cert):
    """Purpose: the certificates of proxied apps that are no longer served (removed, renamed or disabled, manual
             1.8.10.8): each is revoked, then its folder removed.
    Inputs:  v — the settings; base — the deploy base (nginx/certs/apps/<name>); keep — the names still served;
             actor, source — who asked (the revocation's audit); revoke — revoke_cert (tests).
    Returns: {"removed": [names], "errors": {name: why}}: a certificate fabric could not revoke (one it already
             revoked, or one its CA does not know) is still removed, and said.
    Fails:   never.
    Feeds:   proxy/apply_apps."""
    root = os.path.join(base, "nginx", "certs", "apps")
    out = {"removed": [], "errors": {}}
    if not os.path.isdir(root):
        return out
    for name in sorted(os.listdir(root)):
        folder = os.path.join(root, name)
        if name in keep or not os.path.isdir(folder):
            continue
        pem = _first_pem(os.path.join(folder, "fullchain.pem"))
        if pem:
            try:
                revoke(v, actor, "", reason="cessationOfOperation", source=source, pem=pem)
            except (ValidationError, OSError) as e:
                out["errors"][name] = str(e)
            except Exception as e:                  # a CRL publish or reload that failed: said, the folder still goes
                out["errors"][name] = f"revocation failed: {e}"
        shutil.rmtree(folder, ignore_errors=True)
        out["removed"].append(name)
    return out
