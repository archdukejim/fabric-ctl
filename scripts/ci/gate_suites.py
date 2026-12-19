"""CI: suites.yml's last job (decision 2.1.1.113, manual 3.1.2.4): did every job the plan asked for succeed, and, for
main, was the plan the full set? On a pull request into main the job is the check `ready for main`.
    NEEDS='<toJSON(needs)>' FOR_MAIN=true python3 scripts/ci/gate_suites.py"""
import json
import os
import sys

from plan_suites import ARCHES, SUITES


def problems(needs, for_main):
    """Purpose: why this run does not pass. A job that was skipped when the plan wanted it counts as a failure.
    Inputs:  needs — dict, the workflow's `needs` (plan, suite, full, each with result; plan with its outputs);
             for_main — bool, a pull request into main.
    Returns: list of str, empty when it passes.
    Fails:   never: a missing or unreadable plan is a problem.
    Feeds:   main."""
    if needs.get("plan", {}).get("result") != "success":
        return ["plan did not succeed"]
    try:
        out = needs["plan"]["outputs"]
        arches, suites, sandbox = (json.loads(out[k]) for k in ("arches", "suites", "sandbox"))
    except (KeyError, ValueError):
        return ["plan gave no readable plan"]
    bad = []
    if for_main and (arches, suites, sandbox) != (ARCHES, SUITES, True):
        bad.append("the plan is not the full set, which main needs")
    for job, wanted in (("suite", bool(suites)), ("full", sandbox)):
        result = needs.get(job, {}).get("result")
        if result != ("success" if wanted else "skipped"):
            bad.append(f"{job}: {result}, expected {'success' if wanted else 'skipped'}")
    return bad


def main():
    """Purpose: report the run's problems and pass or fail the job.
    Inputs:  none (NEEDS, FOR_MAIN in the environment).
    Returns: 0 when there are none, else 1.
    Fails:   KeyError or ValueError without NEEDS (the job fails).
    Feeds:   .github/workflows/suites.yml (job gate)."""
    bad = problems(json.loads(os.environ["NEEDS"]), os.environ.get("FOR_MAIN") == "true")
    for p in bad:
        print(f"::error::{p}")
    print("failed" if bad else "every planned job succeeded")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
