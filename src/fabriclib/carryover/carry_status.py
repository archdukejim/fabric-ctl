import os

from fabriclib.carryover.carry_record import read_carry_record
from fabriclib.carryover.parts import ORDER, RECORD, WORK_DIR


def carry_status(config_dir, work_dir=WORK_DIR, read=read_carry_record):
    """Purpose: what the carry-over did on this install and what it left, as the console's Backups page shows it
             (manual 1.3.7.16.4): each part's last run, in the parts' order.
    Inputs:  config_dir — fabric's config folder; work_dir — where the record is kept before setup; read —
             read_carry_record (tests give their own).
    Returns: {"parts": [{"part", "when", "file" (the source's name, never its path), "made", "did": how many
             entries it carried, "listed": [[what, why]] left as they are}], "error": ""}; parts [] when none ran.
             A record that cannot be read: parts [] and error saying so, naming the file.
    Fails:   never for the record's content; OSError other than a missing file (an unreadable folder).
    Feeds:   agent/get_backup."""
    try:
        record = read(config_dir, work_dir)
    except ValueError:
        return {"parts": [], "error": f"the carry-over's record cannot be read: {os.path.join(config_dir, RECORD)} "
                                      "is not as fabric wrote it"}
    parts = []
    for part in ORDER:
        run = record.get(part)
        if isinstance(run, dict):
            parts.append({"part": part, "when": run.get("when"), "file": os.path.basename(str(run.get("file") or "")),
                          "made": run.get("made"), "did": len(run.get("did") or []),
                          "listed": [[str(x) for x in pair][:2] for pair in run.get("listed") or []]})
    return {"parts": parts, "error": ""}
