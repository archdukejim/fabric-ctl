"""What each event runs in CI (2.1.1.113, 3.1.2.4): the full set for main, never less when unsure.
    python3 tests/ci/plan_suites_test.py"""
import json
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "scripts", "ci"))
import plan_suites as ps  # noqa: E402

PASS = FAIL = 0


def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"PASS {name}")
    else:
        FAIL += 1
        print(f"FAIL {name} {str(detail)[:400]}")


def got(event, branch="", base="", open_bases=(), files=("src/a.py",), sandbox=False):
    """Purpose: a plan as (kind of architectures, kind of suites, sandbox).
    Inputs:  as plan_suites.plan.
    Returns: tuple.
    Fails:   never.
    Feeds:   the checks."""
    p = ps.plan(event, branch, base, list(open_bases), files if files is None else list(files), sandbox)
    suites = {len(ps.SUITES): "all", len(ps.DOCS_SUITES): "docs", 0: "none"}[len(p["suites"])]
    return "+".join(p["arches"]), suites, p["sandbox"]


BOTH, FULL, NONE = "amd64+arm64", ("amd64+arm64", "all", True), ("", "none", False)
LIGHT, DOCS = ("amd64", "all", False), ("amd64", "docs", False)

check("a pull request into main: the full set", got("pull_request", "9/merge", "main") == FULL)
check("negative: a docs-only pull request into main is never filtered",
      got("pull_request", "9/merge", "main", files=["docs/a.md"]) == FULL)
check("nightly: the full set", got("schedule", "main") == FULL)
check("by hand: both architectures, the sandbox when asked",
      got("workflow_dispatch", "dev/x", sandbox=True) == FULL and got("workflow_dispatch", "dev/x") == (BOTH, "all", False))
check("a push to main: both architectures", got("push", "main", files=["docs/a.md"]) == (BOTH, "all", False))
check("a push to rc: the full set, docs-only too", got("push", "rc/1.0.0", files=["docs/a.md"]) == FULL)
check("a push to rc with its pull request into main open: that run covers it", got("push", "rc/1.0.0", open_bases=["main"]) == NONE)
check("negative: an rc's pull request into another branch covers nothing", got("push", "rc/1.0.0", open_bases=["dev/x"]) == FULL)
check("negative: a branch only starting like rc is a development branch", got("push", "rcx") == LIGHT)
check("a push to a development branch: amd64", got("push", "dev/x") == LIGHT)
check("a push with an open pull request: that run covers it", got("push", "claude/x", open_bases=["dev/x"]) == NONE)
check("a pull request into a development branch: amd64", got("pull_request", "9/merge", "dev/x") == LIGHT)
check("only docs/ changed: the docs suites",
      got("push", "dev/x", files=["docs/a.md"]) == DOCS and got("pull_request", "9/merge", "dev/x", files=["docs/a.md"]) == DOCS)
check("negative: docs with one other file, a docs folder elsewhere, or a root .md is not docs-only",
      all(got("push", "dev/x", files=f) == LIGHT for f in (["docs/a.md", "src/a.py"], ["src/docs/a.md"], ["README.md"])))
check("negative: unknown or no changed files: every suite, never fewer",
      got("push", "dev/x", files=None) == LIGHT and got("push", "dev/x", files=[]) == LIGHT)
check("the docs suites are suites", set(ps.DOCS_SUITES) <= set(ps.SUITES))

with tempfile.TemporaryDirectory() as repo:
    def git(*args):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.test", *args], cwd=repo, check=True, capture_output=True)

    def write(path, text):
        os.makedirs(os.path.dirname(os.path.join(repo, path)), exist_ok=True)
        with open(os.path.join(repo, path), "w", encoding="utf-8") as f:
            f.write(text)

    git("init", "-q", "-b", "main")
    write("src/a.txt", "a file long enough that git would call it moved\n" * 5)
    git("add", "src")
    git("commit", "-qm", "one")
    git("update-ref", "refs/remotes/origin/main", "HEAD")
    git("checkout", "-qb", "dev/x")
    os.makedirs(os.path.join(repo, "docs"))
    git("mv", "src/a.txt", "docs/é a.txt")
    git("commit", "-qm", "two")
    write("docs/b.md", "b\n")
    git("add", "docs")
    git("commit", "-qm", "three")
    here = os.getcwd()
    os.chdir(repo)
    try:
        files = ps.changed_files("main")
        check("the whole branch's changes, not the last commit's; a move out of src counts as src",
              sorted(files) == ["docs/b.md", "docs/é a.txt", "src/a.txt"], files)
        check("negative: a base git does not know: unknown, not empty", ps.changed_files("nowhere") is None)
        out = os.path.join(repo, "out")
        os.environ.update(GITHUB_EVENT_NAME="pull_request", GITHUB_REF_NAME="9/merge", GITHUB_BASE_REF="main",
                          GITHUB_REPOSITORY="o/r", GITHUB_OUTPUT=out, SANDBOX="")
        ps.main()
        with open(out, encoding="utf-8") as f:
            lines = dict(line.strip().split("=", 1) for line in f)
        check("the workflow gets the plan as JSON", json.loads(lines["arches"]) == ps.ARCHES
              and json.loads(lines["suites"]) == ps.SUITES and lines["sandbox"] == "true", lines)
    finally:
        os.chdir(here)

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
