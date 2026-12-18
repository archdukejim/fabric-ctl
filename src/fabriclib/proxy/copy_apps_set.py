import os
import shutil


def copy_apps_set(src, dest):
    """Purpose: make one folder of proxied apps' files hold exactly another's (manual 1.8.10.11, 1.8.10.17): the swap of
             an apply (apps.next to apps.d), what nginx is given (apps.run), the last good set (apps.good), the failed
             one (apps.failed).
    Inputs:  src — the folder to copy from, or None for no apps at all; dest — the folder to fill (made if missing).
    Returns: the names of the apps' files now in dest, sorted.
    Fails:   OSError from reading or writing.
    Feeds:   proxy/apply_apps, proxy/prestart_apps."""
    os.makedirs(dest, mode=0o755, exist_ok=True)
    tmp = dest.rstrip("/") + ".tmp"
    shutil.rmtree(tmp, ignore_errors=True)
    os.makedirs(tmp, mode=0o755)
    names = []
    if src and os.path.isdir(src):
        for f in sorted(os.listdir(src)):
            if f.endswith(".conf"):
                shutil.copyfile(os.path.join(src, f), os.path.join(tmp, f))
                os.chmod(os.path.join(tmp, f), 0o644)
                names.append(f)
    for f in os.listdir(dest):                          # dest stays the same folder: nginx's mount points at it
        os.remove(os.path.join(dest, f))
    for f in names:
        os.replace(os.path.join(tmp, f), os.path.join(dest, f))
    shutil.rmtree(tmp, ignore_errors=True)
    return names
