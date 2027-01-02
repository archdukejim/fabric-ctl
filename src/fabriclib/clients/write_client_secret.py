import os

FOLDER = "/root/fabric-clients"         # root's own, outside fabric's files: fabric keeps no copy of a secret


def write_client_secret(name, secret, folder=FOLDER):
    """Purpose: a client's secret written where root alone reads it (manual 1.3.3.3.1; global Rule 10: never printed,
             never an argument), for the administrator to carry to the product and then delete here.
    Inputs:  name — the client's name; secret — str; folder — where (tests pass their own).
    Returns: str, the file's path: <folder>/<name>.secret, mode 0600 in a folder of mode 0700, replacing an older one.
    Fails:   OSError if the folder or the file cannot be written.
    Feeds:   run_client_command (add, rotate)."""
    os.makedirs(folder, mode=0o700, exist_ok=True)
    os.chmod(folder, 0o700)
    path = os.path.join(folder, f"{name}.secret")
    new = path + ".new"
    with open(os.open(new, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        f.write(secret + "\n")
    os.chmod(new, 0o600)
    os.replace(new, path)
    return path
