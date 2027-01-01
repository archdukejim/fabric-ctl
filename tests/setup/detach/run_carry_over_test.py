#!/usr/bin/env python3
"""The rest of setup's carry-over, once setup has finished (setup/detach/run_carry_over; manual 1.3.7.16.4 as
built): the parts after setup run from the recorded bundle with the handed-over key and the outcome is kept for the
finish; a part that refuses, or a resumed run without the key, is said with the command that finishes it, and
setup's own result is left alone. The carry-over is stood in for (tests/carryover/carry_over_test.py is its own).

    python3 tests/setup/detach/run_carry_over_test.py
"""
import contextlib
import io
import os
import sys
import types

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path.insert(0, os.path.join(ROOT, "src"))
import fabriclib.setup.detach.run_carry_over as rco  # noqa: E402
from fabriclib.common.errors import ValidationError  # noqa: E402

PASS = FAIL = 0


def check(name, ok, detail=""):
    global PASS, FAIL
    PASS, FAIL = PASS + bool(ok), FAIL + (not ok)
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  -> {str(detail)[:600]}"))


rco.read_build = lambda source_dir: {"version": "0.12.0"}
BUNDLE = "/var/backups/fabric/old.fabric.tar"
KEY = {"passphrase": "a bundle passphrase", "private_key": None}
CTX = types.SimpleNamespace(deploy_base="/opt", config_dir="/opt/fabric/config", source_dir="/usr/share/fabric")


def run(key, carry):
    record, saved, said = {"state": "done", "result": 0, "options": {"carry_over": {"bundle": BUNDLE}}}, [], io.StringIO()
    with contextlib.redirect_stdout(said):
        out = rco.run_carry_over(CTX, record, lambda r: saved.append(dict(r)), key, carry=carry)
    return out, record, saved, said.getvalue()


calls = []


def carried(base, config_dir, path, key, version, actor):
    calls.append((base, config_dir, path, key, version, actor))
    return {"state": "done", "parts": ["dns", "people", "signin"], "settings_file": None,
            "left": {"dns": 2, "people": 0, "signin": 1}}


out, record, saved, said = run(KEY, carried)
check("the parts after setup run from the recorded bundle, with the handed-over key, as setup",
      calls == [("/opt", "/opt/fabric/config", BUNDLE, KEY, "0.12.0", "setup")], calls)
check("the outcome is kept in the run's record for the finish: the parts, and how many entries each left",
      record["carried"] == {"state": "done", "parts": ["dns", "people", "signin"],
                            "left": {"dns": 2, "people": 0, "signin": 1}} and saved[-1]["carried"] == record["carried"],
      record)
check("the key is in no record and no line of the log", "a bundle passphrase" not in str(saved) + said, said)


def refusing(base, config_dir, path, key, version, actor):
    raise ValidationError("the signin part does not run: Keycloak does not answer")


out, record, saved, said = run(KEY, refusing)
check("negative: a part that refuses: said with the command that finishes it, kept for the finish",
      record["carried"] == {"state": "failed", "error": "the signin part does not run: Keycloak does not answer",
                            "finish": f"sudo fabricctl carry-over run {BUNDLE}"}
      and "error: the carry-over stopped" in said and f"sudo fabricctl carry-over run {BUNDLE}" in said
      and saved[-1]["carried"]["state"] == "failed", (record, said))
check("negative: …and setup's own result is left alone: fabric is set up, a resume has nothing to run again",
      record["state"] == "done" and record["result"] == 0, record)

calls.clear()
out, record, saved, said = run(None, carried)
check("negative: a resumed run holds no key: nothing is carried, and the command that asks for it is said",
      calls == [] and record["carried"]["state"] == "waiting" and "warning:" in said
      and f"sudo fabricctl carry-over run {BUNDLE}" in said and saved[-1]["carried"]["finish"].endswith(BUNDLE),
      (calls, record, said))
print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
