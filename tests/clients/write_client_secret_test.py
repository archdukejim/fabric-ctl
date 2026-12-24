#!/usr/bin/env python3
"""A client's secret in a file root alone reads (clients/write_client_secret; manual 1.3.3.3.1; global Rule 10).
    python3 tests/clients/write_client_secret_test.py      (the modes are checked on Linux)
"""
import os
import stat
import tempfile

from _checks import check, done
from fabriclib.clients.write_client_secret import FOLDER, write_client_secret

posix = os.name == "posix"
with tempfile.TemporaryDirectory() as top:
    folder = os.path.join(top, "clients")
    path = write_client_secret("pxe", "s3cret-one", folder)
    check("the file is <folder>/<name>.secret and holds the secret", path == os.path.join(folder, "pxe.secret")
          and open(path).read() == "s3cret-one\n")
    if posix:
        check("the file is 0600 in a folder of 0700", stat.S_IMODE(os.stat(path).st_mode) == 0o600
              and stat.S_IMODE(os.stat(folder).st_mode) == 0o700)
        os.chmod(folder, 0o755)
        os.chmod(path, 0o644)
    again = write_client_secret("pxe", "s3cret-two", folder)
    check("a rotation replaces it, nothing left beside it", again == path and open(path).read() == "s3cret-two\n"
          and os.listdir(folder) == ["pxe.secret"], os.listdir(folder))
    if posix:
        check("...and a folder or file someone opened up is closed again",
              stat.S_IMODE(os.stat(path).st_mode) == 0o600 and stat.S_IMODE(os.stat(folder).st_mode) == 0o700)
    try:
        write_client_secret("pxe", "x", os.path.join(path, "under-a-file"))
        said = ""
    except OSError as exc:
        said = type(exc).__name__
    check("a folder that cannot be made: OSError, the old secret's file untouched",
          said and open(path).read() == "s3cret-two\n", said)
check("the default folder is root's own, outside fabric's files", FOLDER == "/root/fabric-clients")
done()
