import json
import os
import time

from fabriclib.carryover.parts import RECORD, WORK_DIR


def read_carry_record(config_dir, work_dir=WORK_DIR):
    """Purpose: what the carry-over has done on this host (manual 1.3.7.16.2): each part's last run.
    Inputs:  config_dir — fabric's config folder; work_dir — where the record is kept before setup.
    Returns: {part: {"when", "file", "made", "did": [str], "listed": [[what, why]]}}; the config folder's record
             with the parts only the work folder's has (run before setup) added. {} when no part ran.
    Fails:   ValueError for a record that is not JSON (a hand edit); OSError.
    Feeds:   write_carry_record, carryover/run_carry_over_command (`status`)."""
    out = {}
    for folder in (work_dir, config_dir):
        path = os.path.join(folder, RECORD)
        if os.path.exists(path):
            with open(path) as f:
                out.update(json.load(f))
    return out


def write_carry_record(config_dir, part, manifest, source, did, listed, set_up, work_dir=WORK_DIR):
    """Purpose: record one part's run, atomically (0600). Before setup the record is in the work folder; the
             first part run after setup moves it into fabric's config folder.
    Inputs:  config_dir — fabric's config folder; part — the part's name; manifest — the source's manifest (made);
             source — the file's name; did — [str] what it did; listed — [(what, why)] what it left; set_up —
             whether fabric is set up here; work_dir — the folder used before setup.
    Returns: the record's path.
    Fails:   ValueError from read_carry_record; OSError.
    Feeds:   carryover/run_carry_over_command."""
    record = read_carry_record(config_dir, work_dir)
    record[part] = {"when": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "file": os.path.basename(source),
                    "made": manifest.get("made"), "did": list(did), "listed": [list(pair) for pair in listed]}
    folder = config_dir if set_up else work_dir
    os.makedirs(folder, mode=0o700, exist_ok=True)
    path = os.path.join(folder, RECORD)
    fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(record, f, indent=2)
    os.replace(path + ".tmp", path)
    before = os.path.join(work_dir, RECORD)
    if set_up and os.path.exists(before):
        os.remove(before)
    return path
