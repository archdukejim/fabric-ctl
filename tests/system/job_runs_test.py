#!/usr/bin/env python3
"""When fabric's scheduled jobs last ran (`system/job_runs`, `system/show_job_runs`, `ipam/sync/sync_status`; manual
1.8.9.NEW-job-runs): each outcome, a host just started, a job not installed, systemd not answering, the certificate
renewal's own record. systemd's answers are text here; the sandbox asks the real one (`fabricctl status`).

    python3 tests/system/job_runs_test.py
"""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "src"))
from fabriclib.ipam.sync.sync_status import sync_status  # noqa: E402
from fabriclib.system.job_runs import JOBS, job_runs  # noqa: E402
from fabriclib.system.show_job_runs import show_job_runs  # noqa: E402

FAILED = 0


def check(name, cond, detail=""):
    global FAILED
    FAILED += not cond
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  -> {detail}"))


def unit(name, load="loaded", active="inactive", result="success", start="", end=""):
    return (f"Id={name}.service\nLoadState={load}\nActiveState={active}\nResult={result}\n"
            f"ExecMainStartTimestamp={start}\nExecMainExitTimestamp={end}\n")


def systemd(*units, code=0, err=""):
    return lambda cmd, **kw: subprocess.CompletedProcess(cmd, code, "\n".join(units), err)


NONE = os.path.join(tempfile.mkdtemp(), "none.json")
out = job_runs(run=systemd(unit("fabric-sizing", start="@1790000000", end="@1790000005"),
                           unit("fabric-grants", active="failed", result="exit-code", start="@1790000100", end="@1790000101"),
                           unit("fabric-machines", result="exec-condition", end=""),
                           unit("fabric-plan-watch", active="activating", start="@1790000200", end="@1790000170"),
                           unit("fabric-db-rotate"), unit("fabric-dns-log", load="not-found")), renewal=NONE)
got = {j["name"]: (j["at"], j["result"]) for j in out["jobs"]}
check("each outcome: finished, failed, skipped by its condition, running now (since its start), no run yet",
      got == {"fabric-sizing": (1790000005, "ok"), "fabric-grants": (1790000101, "failed"),
              "fabric-machines": (None, "skipped"), "fabric-plan-watch": (1790000200, "running"),
              "fabric-db-rotate": (None, "")} and out["error"] == "", out)
check("a failed job comes first; a job not installed here is left out",
      out["jobs"][0]["name"] == "fabric-grants" and "fabric-dns-log" not in got, out)
check("every job says in words what it does", all(j["what"] == JOBS[j["name"]] and j["what"] for j in out["jobs"]))

for run, why in ((systemd(code=1, err="Failed to connect to bus"), "Failed to connect to bus"),
                 (lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError("systemctl")), "systemctl")):
    bad = job_runs(run=run, renewal=NONE)
    check(f"negative: systemd not answering ({why}): no jobs, and why", bad["jobs"] == [] and why in bad["error"], bad)

record = os.path.join(tempfile.mkdtemp(), "cert-renewal.json")
for ok, result in ((True, "ok"), (False, "failed")):
    with open(record, "w") as f:
        json.dump({"when": "2026-12-31T03:10:00+00:00", "ok": ok}, f)
    jobs = job_runs(run=systemd(unit("fabric-certs")), renewal=record)["jobs"]
    check(f"after a restart the certificate renewal's own record is used ({result})",
          (jobs[0]["at"], jobs[0]["result"]) == ("2026-12-31T03:10:00+00:00", result), jobs)
jobs = job_runs(run=systemd(unit("fabric-certs", end="@1790000300")), renewal=record)["jobs"]
check("...and systemd's run once it has one", jobs[0]["at"] == 1790000300 and jobs[0]["result"] == "ok", jobs)
with open(record, "w") as f:
    f.write("not json")
jobs = job_runs(run=systemd(unit("fabric-certs")), renewal=record)["jobs"]
check("negative: a damaged record is no run, never an error", jobs[0]["at"] is None and jobs[0]["result"] == "", jobs)


def printed(result):
    text = io.StringIO()
    with contextlib.redirect_stdout(text):
        show_job_runs(lambda: result)
    return text.getvalue()


text = printed(out)
check("fabricctl status: each job's time in UTC, a failed one with the command that shows why",
      "fabric-sizing        finished 2026-09-21 14:13:25 UTC" in text and "FAILED" in text
      and "(journalctl -u fabric-grants)" in text and "not since this host started" in text and "skipped" in text, text)
check("negative: systemd not answering is said, never raised", "no bus" in printed({"jobs": [], "error": "no bus"}))
check("negative: nothing installed: says none", "none installed" in printed({"jobs": [], "error": ""}))

polled = sync_status({"install_kea": True}, load=lambda name: {"usn": 7},
                     runs=lambda names: {"jobs": [{"at": 1790000400}], "error": ""})
check("Networks' Sync now card: when the poll last ran", polled["ran"] == 1790000400 and polled["usn"] == 7, polled)
check("negative: no run known, or Kea not installed: none said",
      sync_status({"install_kea": True}, load=lambda n: {}, runs=lambda n: {"jobs": [], "error": "x"})["ran"] is None
      and sync_status({}, runs=None)["ran"] is None)

sys.exit(1 if FAILED else 0)
