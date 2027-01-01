import hashlib
import os
import subprocess
import tempfile
import time

from fabriclib.common.errors import ValidationError

TRIES = 3
WAIT = 2
TAR = ["tar", "--create", "--file=-", "--xattrs", "--xattrs-include=*", "--acls", "--numeric-owner", "--sparse",
       "--directory=/"]


def pack_section(dest, paths, recipient, extra_dir=None, tries=TRIES, wait=WAIT):
    """Purpose: one section's file of a bundle (manual 1.3.7.2), streamed `tar | zstd | age` so nothing of it is ever
             written unencrypted; owners, modes, ACLs and extended attributes kept (SYSVOL's NT ACLs are xattrs).
             A copy during which a file changed is not whole: it is thrown away and made again (1.3.7.4), since a
             service held still for the copy may still be finishing what it had begun (BIND writes a frozen zone's
             file after `rndc freeze` answers).
    Inputs:  dest — the section's file, <section>.tar.zst.age, written as dest + ".part" and renamed when whole;
             paths — [(abs path, [abs paths or file-name patterns such as "*.ldb" to leave out])] from section_paths
             or backup_plan; recipient — the bundle's public key;
             extra_dir — a folder of online dumps (1.3.7.4) packed under its own absolute path, or None;
             tries — how many copies are made at most while files keep changing; wait — seconds between them.
    Returns: {"file": basename, "size": int, "sha256": hex} of the encrypted file.
    Fails:   ValidationError when tar, zstd or age fails, or when a file still changed during the last copy (the
             .part file is removed); OSError.
    Feeds:   make_bundle."""
    names = [p.lstrip("/") for p, _ in paths] + ([extra_dir.lstrip("/")] if extra_dir else [])
    excludes = [f"--exclude={s.lstrip('/')}" for _, skip in paths for s in skip]
    part = dest + ".part"
    for left in range(tries - 1, -1, -1):
        failed, why = _pack(part, names, excludes, recipient)
        if not failed:
            break
        os.remove(part)
        # tar exits 1, and only 1, when a file changed while it read it; anything else will not mend by itself
        if failed != ("tar", 1) or not left:
            raise ValidationError(f"{os.path.basename(dest)}: {failed[0]} failed: {why}")
        time.sleep(wait)
    digest = hashlib.sha256()
    with open(part, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    os.replace(part, dest)
    return {"file": os.path.basename(dest), "size": os.path.getsize(dest), "sha256": digest.hexdigest()}


def _pack(part, names, excludes, recipient):
    """Purpose: one copy of a section, `tar | zstd | age`, into its part file (0600).
    Inputs:  part — the file written; names — the paths packed, relative to /; excludes — tar's --exclude
             arguments; recipient — the bundle's public key.
    Returns: (None, "") when every program ended well, else ((program, its exit status), the last line it wrote)
             for the first of tar, zstd and age that did not.
    Fails:   OSError.
    Feeds:   pack_section."""
    fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        errs = {n: tempfile.TemporaryFile() for n in ("tar", "zstd", "age")}
        tar = subprocess.Popen([*TAR, *excludes, "--", *names] if names else [*TAR, "--files-from=/dev/null"],
                               stdout=subprocess.PIPE, stderr=errs["tar"])
        zstd = subprocess.Popen(["zstd", "-q", "-T0", "-3", "-c"], stdin=tar.stdout, stdout=subprocess.PIPE,
                                stderr=errs["zstd"])
        tar.stdout.close()
        age = subprocess.Popen(["age", "-r", recipient], stdin=zstd.stdout, stdout=fd, stderr=errs["age"])
        zstd.stdout.close()
        for proc in (tar, zstd, age):
            proc.wait()
        failed = [(n, p.returncode) for n, p in (("tar", tar), ("zstd", zstd), ("age", age)) if p.returncode != 0]
    finally:
        os.close(fd)
    if not failed:
        return None, ""
    errs[failed[0][0]].seek(0)
    why = errs[failed[0][0]].read().decode(errors="replace").strip().splitlines()
    return failed[0], why[-1] if why else "no reason"
