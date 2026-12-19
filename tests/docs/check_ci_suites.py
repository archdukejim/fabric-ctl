#!/usr/bin/env python3
"""Every suite of tests/run-all.sh runs in CI before main, on both architectures (decisions 2.1.1.37, 2.1.1.113): deploy and zones
never did, unseen, until 2026-11-05, and a red deploy went in that way (2.3.1.53). The suites the plan gives a pull request into
main (scripts/ci/plan_suites.py), with lint in lint.yml and the sandbox in its own job.

    python3 tests/docs/check_ci_suites.py
"""
import os
import re
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "scripts", "ci"))
from plan_suites import plan  # noqa: E402

SEPARATE = {"lint": ("lint.yml", "tests/lint/run.sh"), "sandbox": ("suites.yml", "tests/run-all.sh sandbox")}


def local_suites(text):
    """Purpose: the suites run-all.sh knows, from its case branches.
    Inputs:  text — str, run-all.sh.
    Returns: set of str.
    Fails:   never.
    Feeds:   main."""
    return set(re.findall(r"^\s+([a-z0-9]+)\)\s", text, re.M))


def planned_suites(chosen):
    """Purpose: the suites of a plan; "render nginx", one job, is two.
    Inputs:  chosen — dict, plan_suites.plan's.
    Returns: set of str.
    Fails:   never.
    Feeds:   main."""
    return {name for job in chosen["suites"] for name in job.split()}


def unwired(text):
    """Purpose: what suites.yml must hold for the plan to decide its jobs, and does not.
    Inputs:  text — str, suites.yml.
    Returns: list of str.
    Fails:   never.
    Feeds:   main."""
    return [w for w in ("python3 scripts/ci/plan_suites.py", "fromJSON(needs.plan.outputs.arches)", "fromJSON(needs.plan.outputs.suites)",
                        "needs.plan.outputs.sandbox == 'true'", "python3 scripts/ci/gate_suites.py") if w not in text]


def main():
    """Purpose: compare them; first prove the check can fail.
    Inputs:  none.
    Returns: 0 when every suite runs in CI before main, 1 with what does not.
    Fails:   OSError reading the files.
    Feeds:   tests/docs/run.py."""
    assert local_suites("        deploy)   run deploy   x\n        zones)    run zones    y\n") == {"deploy", "zones"}
    assert planned_suites({"suites": ["docs", "render nginx"]}) == {"docs", "render", "nginx"}
    assert local_suites("        deploy)   run deploy   x\n") - planned_suites({"suites": ["docs"]}) == {"deploy"}
    assert len(unwired("jobs:")) == 5

    def read(*path):
        with open(os.path.join(REPO, *path), encoding="utf-8") as f:
            return f.read()

    workflow = read(".github", "workflows", "suites.yml")
    chosen = plan("pull_request", "9/merge", "main", [], ["docs/README.md"], False)
    wrong = [f"suites.yml lacks {w}" for w in unwired(workflow)]
    wrong += [f"a pull request into main does not run {w}" for w, ok in
              (("amd64 and arm64", chosen["arches"] == ["amd64", "arm64"]), ("the sandbox", chosen["sandbox"])) if not ok]
    for w in wrong:
        print(f"    {w}")
    missing = local_suites(read("tests", "run-all.sh")) - planned_suites(chosen)
    for suite, (workflow, command) in SEPARATE.items():
        if command in read(".github", "workflows", workflow):
            missing.discard(suite)
    for suite in sorted(missing):
        print(f"    {suite}: in tests/run-all.sh, and CI never runs it")
    print(f"    {len(missing)} suite(s) CI never runs")
    return 1 if missing or wrong else 0


if __name__ == "__main__":
    sys.exit(main())
