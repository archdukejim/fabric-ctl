import os
import stat

from fabriclib.backup.check_bundle import check_bundle
from fabriclib.backup.receive_upload import receive_upload
from fabriclib.common.errors import ValidationError


def _take_upload(path, folder, receive=receive_upload):
    """Purpose: an upload the listener saved, taken out of its folder into the backups folder as root's own file
             (manual 1.3.7.10): copied through receive_upload, which checks it whole, then the listener's copy removed;
             nothing is read through a link or from anything but a plain file.
    Inputs:  path — the file in the upload folder; folder — the backups folder; receive — receive_upload (tests).
    Returns: the bundle's path in the backups folder.
    Fails:   ValidationError: receive_upload's (not a bundle's name, already there, not whole), or not a plain file;
             OSError. The listener's copy is removed either way.
    Feeds:   pick_bundle."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0))
        with os.fdopen(fd, "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                raise ValidationError("the upload is not a plain file")
            out = receive(os.path.basename(path), iter(lambda: f.read(1 << 20), b""), folder=folder)
    finally:
        if os.path.lexists(path):
            os.remove(path)
    return os.path.join(folder, out["file"])


def pick_bundle(question, folder, bundles, upload_dir=None, doing="restored"):
    """Purpose: the bundle a restore or a carry-over reads (manual 1.3.7.10 step 1): one of the backups folder's, by
             its number, a path typed, or (on the site) an upload, whose answer is its path in the upload folder.
    Inputs:  question — the caller's own question, called with (prompt, default) and returning the answer: each
             caller asks under its own ID ("restore.bundle", "carry_over.bundle"), where the entry-point inventory
             finds it; folder — the backups folder; bundles — list_bundles(folder); upload_dir — the upload
             folder, or None; doing — the word its refusals use.
    Returns: (path, manifest) of a whole bundle (check_bundle passed).
    Fails:   never for a bad answer: it is said, and asked again.
    Feeds:   setup/site/ask_restore, setup/ask_carry_over."""
    usable = [b for b in bundles if not b["error"]]
    if bundles:
        print(f"\n  Bundles in {folder}:")
        for n, b in enumerate(bundles, 1):
            what = b["error"] or f"fabric {b['fabric_version']}, {b['kind']}, {round(b['size'] / (1 << 20), 1)} MiB"
            print(f"    {n}. {b['file']}  ({what})")
    else:
        print(f"\n  No bundle is in {folder}: copy one there (root, 0600), or type its path on this host.")
    default = str(bundles.index(usable[0]) + 1) if usable else None
    while True:
        answer = question("The bundle: its number, or its path on this host"
                          + (f" [{default}]" if default else "") + ": ", default).strip()
        path = bundles[int(answer) - 1]["path"] if answer.isdigit() and 0 < int(answer) <= len(bundles) else answer
        if upload_dir and path and os.path.dirname(os.path.abspath(path)) == os.path.abspath(upload_dir):
            try:
                path = _take_upload(path, folder)
                print(f"  {os.path.basename(path)} uploaded, whole, and kept in {folder}")
            except (ValidationError, OSError) as exc:
                print(f"  The upload cannot be {doing}: {exc}. Nothing of it is kept.")
                continue
        if not path or not os.path.isfile(path):
            print(f"  {answer!r}: not a bundle listed, nor a file on this host")
            continue
        try:
            return path, check_bundle(path)
        except (ValidationError, OSError) as exc:
            print(f"  {os.path.basename(path)} cannot be {doing}: {exc}")
