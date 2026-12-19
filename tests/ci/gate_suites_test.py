"""The suites' last job (2.1.1.113, 3.1.2.4): nothing skipped, cancelled or light ever passes for main.
    python3 tests/ci/gate_suites_test.py"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "scripts", "ci"))
from gate_suites import problems  # noqa: E402
from plan_suites import ARCHES, DOCS_SUITES, SUITES  # noqa: E402

PASS = FAIL = 0


def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"PASS {name}")
    else:
        FAIL += 1
        print(f"FAIL {name} {str(detail)[:400]}")


def needs(arches, suites, sandbox, suite, full, plan="success"):
    """Purpose: the workflow's `needs` for a plan and its jobs' results.
    Inputs:  the plan's three values; the results of suite, full and plan.
    Returns: dict.
    Fails:   never.
    Feeds:   the checks."""
    outputs = {"arches": json.dumps(arches), "suites": json.dumps(suites), "sandbox": json.dumps(sandbox)}
    return {"plan": {"result": plan, "outputs": outputs}, "suite": {"result": suite}, "full": {"result": full}}


check("main: the full set, every job passed", not problems(needs(ARCHES, SUITES, True, "success", "success"), True))
for result in ("failure", "cancelled", "skipped"):
    check(f"negative: a suite or the sandbox {result} fails",
          problems(needs(ARCHES, SUITES, True, result, "success"), True)
          and problems(needs(ARCHES, SUITES, True, "success", result), True))
    check(f"negative: the plan {result} fails", problems(needs(ARCHES, SUITES, True, "success", "success", result), True))
check("negative: a light, docs-only, empty or sandbox-less run never passes for main",
      all(problems(n, True) for n in (needs(["amd64"], SUITES, False, "success", "skipped"),
                                      needs(["amd64"], DOCS_SUITES, False, "success", "skipped"),
                                      needs([], [], False, "skipped", "skipped"),
                                      needs(ARCHES, SUITES, False, "success", "skipped"))))
check("a light run passes for a development branch", not problems(needs(["amd64"], SUITES, False, "success", "skipped"), False))
check("a push its pull request covers passes", not problems(needs([], [], False, "skipped", "skipped"), False))
check("negative: a light run's failed suite fails", problems(needs(["amd64"], SUITES, False, "failure", "skipped"), False))
check("negative: no plan, or one that cannot be read, fails",
      problems({}, False) and problems({"plan": {"result": "success", "outputs": {"arches": "x"}}}, False))

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
