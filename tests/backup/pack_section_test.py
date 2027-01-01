#!/usr/bin/env python3
"""A section's copy made again when a file changed during it (backup/pack_section; manual 1.3.7.4), with the real
tar, zstd and age and a real writer: a file still being written during the first copy and quiet by the second is
packed whole; one that never goes quiet is refused, nothing left behind; a fault that is not a changed file is not
tried again. Found 2027-01-01: BIND wrote a frozen zone's file after `rndc freeze` had answered, and the bundle
failed.

    sudo python3 tests/backup/pack_section_test.py
"""
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))
from fabriclib.backup.pack_section import pack_section  # noqa: E402
from fabriclib.common.errors import ValidationError  # noqa: E402

FAILED = 0


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {detail}"))


def writer(path, seconds):
    """Appends to `path` without pause for `seconds`, as a service still writing its file does."""
    def run():
        end = time.monotonic() + seconds
        with open(path, "ab") as f:
            while time.monotonic() < end:
                f.write(b"x" * 64)
                f.flush()
    thread = threading.Thread(target=run)
    thread.start()
    return thread


tmp = tempfile.mkdtemp()
data = os.path.join(tmp, "data")
os.makedirs(data)
with open(os.path.join(data, "zone.db"), "wb") as f:
    f.write(os.urandom(60 << 20))       # big enough that a copy takes longer than one write
with open(os.path.join(data, "named.conf"), "w") as f:
    f.write("options {};\n")
keyfile = os.path.join(tmp, "key")
keygen = subprocess.run(["age-keygen", "-o", keyfile], capture_output=True, text=True)
recipient = subprocess.run(["age-keygen", "-y", keyfile], capture_output=True, text=True).stdout.strip()
dest = os.path.join(tmp, "dns.tar.zst.age")

busy = writer(os.path.join(data, "zone.db"), 1.0)
started = time.monotonic()
entry = pack_section(dest, [(data, [])], recipient, tries=3, wait=1.5)
took = time.monotonic() - started
busy.join()
check("positive: a file still written during the first copy is packed once it is quiet",
      entry["file"] == "dns.tar.zst.age" and took >= 1.5 and not os.path.exists(dest + ".part"), (entry, took))
out = os.path.join(tmp, "out")
os.makedirs(out)
subprocess.run(f"age -d -i '{keyfile}' '{dest}' | zstd -d -q | tar -x -C '{out}'", shell=True, check=True)
got = os.path.join(out, data.lstrip("/"), "zone.db")
check("...and what was packed is the file as it is now, whole",
      os.path.exists(got) and os.path.getsize(got) == os.path.getsize(os.path.join(data, "zone.db")),
      os.path.exists(got) and os.path.getsize(got))

os.remove(dest)
busy = writer(os.path.join(data, "zone.db"), 6.0)
try:
    pack_section(dest, [(data, [])], recipient, tries=2, wait=0.5)
    check("negative: a file that never goes quiet is refused, saying a file changed", False, "packed")
except ValidationError as exc:
    check("negative: a file that never goes quiet is refused, saying a file changed",
          "tar failed" in str(exc) and "changed as we read it" in str(exc), exc)
busy.join()
check("...and neither the section's file nor its part is left", not os.path.exists(dest)
      and not os.path.exists(dest + ".part"), os.listdir(tmp))

started = time.monotonic()
try:
    pack_section(dest, [(os.path.join(tmp, "not-there"), [])], recipient, tries=3, wait=5)
    check("negative: a folder that is not there is refused at once, not tried again", False, "packed")
except ValidationError as exc:
    check("negative: a folder that is not there is refused at once, not tried again",
          time.monotonic() - started < 4 and "tar failed" in str(exc) and not os.path.exists(dest + ".part"), exc)

shutil.rmtree(tmp)
print("\nall passed" if not FAILED else f"\n{FAILED} FAILED")
sys.exit(1 if FAILED else 0)
