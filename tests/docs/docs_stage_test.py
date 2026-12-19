#!/usr/bin/env python3
"""What the docs suite asks of each branch (scripts/docs/docs_stage.py, tests/docs/check_numbers.py; decision 2.1.1.114,
manual 3.1.2.10). Pure, and a scratch git repository holding the real checks and a manual of two subchapters.
    python3 tests/docs/docs_stage_test.py"""
import os
import shutil
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "scripts", "docs"))
from docs_stage import docs_stage, stage  # noqa: E402

NEW = ".NEW-"                       # kept apart from its number, so this file holds no reference itself
PASS = FAIL = 0


def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"PASS {name}")
    else:
        FAIL += 1
        print(f"FAIL {name} {str(detail)[:600]}")


check("a feature branch, one named dev/ included, is light",
      {stage(b) for b in ("claude/x", "dev/ci-light", "dev/0.10.0-access", "dev/0.10.x-proxy", "docs/y")} == {"branch"})
check("the release's branch, a candidate and no branch are held to their generated files and numbers",
      {stage(b) for b in ("dev/0.10.4", "rc/0.10.4", "")} == {"release"})
check("main, and a pull request into it from any branch, is held to all of it",
      {stage("main"), stage("claude/x", "main"), stage("rc/0.10.4", "main")} == {"main"})
CI = {"GITHUB_ACTIONS": "true"}
check("in GitHub Actions the environment decides: a push, pull requests and a tag",
      [docs_stage({**CI, "GITHUB_REF_NAME": "dev/0.10.4"}),
       docs_stage({**CI, "GITHUB_REF_NAME": "44/merge", "GITHUB_HEAD_REF": "claude/x", "GITHUB_BASE_REF": "dev/0.10.4"}),
       docs_stage({**CI, "GITHUB_REF_NAME": "44/merge", "GITHUB_HEAD_REF": "claude/x", "GITHUB_BASE_REF": "main"}),
       docs_stage({**CI, "GITHUB_REF_NAME": "v0.10.4", "GITHUB_REF_TYPE": "tag"})] == ["release", "branch", "main", "main"])

root = tempfile.mkdtemp(prefix="fabric-stage-")
ENV = {k: v for k, v in os.environ.items() if not k.startswith("GITHUB_")}
MANUAL = {"docs/volume_1_x/1.1.1-a.md": "# 1.1.1 A\n\n## 1.1.1.1 One\n\n```bash\n# 1.1.1.1 a comment\n```\n",
          "docs/volume_1_x/1.1.2-b.md": "# 1.1.2 B\n\n## 1.1.2.1 One\n"}
GOOD = {f"docs/pending/b/1.1.1{NEW}one.md": f"## 1.1.1{NEW}one Title\n\nText.\n", "src/x.py": f"# 1.1.1{NEW}one.1\n"}


def numbers(branch, files):
    """Purpose: run check_numbers.py on a branch of the scratch repository with these files beside the manual.
    Inputs:  branch; files — {path: text}.
    Returns: (exit status, output).
    Fails:   subprocess.CalledProcessError if git fails.
    Feeds:   the checks."""
    for folder in ("docs", "src"):
        shutil.rmtree(os.path.join(root, folder), ignore_errors=True)
    for path, text in {**MANUAL, **files}.items():
        os.makedirs(os.path.dirname(os.path.join(root, path)), exist_ok=True)
        with open(os.path.join(root, path), "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    subprocess.run(["git", "-C", root, "symbolic-ref", "HEAD", f"refs/heads/{branch}"], check=True)
    done = subprocess.run([sys.executable, "tests/docs/check_numbers.py"], cwd=root, env=ENV, capture_output=True,
                          text=True, encoding="utf-8")
    return done.returncode, done.stdout + done.stderr


try:
    subprocess.run(["git", "init", "-q", root], check=True)
    for script in ("scripts/docs/docs_stage.py", "scripts/docs/pending_topics.py", "scripts/docs/product_code.py",
                   "scripts/docs/review_ledger.py", "tests/docs/check_numbers.py"):
        os.makedirs(os.path.dirname(os.path.join(root, script)), exist_ok=True)
        shutil.copy(os.path.join(REPO, script), os.path.join(root, script))
    got = numbers("claude/b", GOOD)
    check("a feature branch may hold a pending topic, cited by its name", got[0] == 0, got)
    got = numbers("dev/1.0.0", {})
    check("a release's branch with each number once passes; a comment in a code block is no heading", got[0] == 0, got)
    for name, branch, files, said in (
            ("a pending topic on the release's branch", "dev/1.0.0", GOOD, "still pending"),
            ("a reference to no pending topic", "claude/b", {"src/x.py": f"# 1.1.1{NEW}gone\n"}, "names no pending topic"),
            ("a number used twice", "claude/b", {"docs/volume_1_x/1.1.3-c.md": "## 1.1.1.1 Again\n"}, "1.1.1.1 is the number"),
            ("a topic for no subchapter", "claude/b", {f"docs/pending/b/9.9.9{NEW}x.md": f"## 9.9.9{NEW}x T\n"},
             "no subchapter 9.9.9"),
            ("a heading that is not the file's name", "claude/b", {f"docs/pending/b/1.1.1{NEW}x.md": "## 1.1.1.2 T\n"},
             "its first line must be"),
            ("a misnamed pending file", "claude/b", {"docs/pending/b/notes.md": "x\n"}, "a pending topic is"),
            ("one name in two branches' folders", "claude/b", {**GOOD, f"docs/pending/c/1.1.1{NEW}one.md":
                                                              f"## 1.1.1{NEW}one Other\n"}, "is also"),
            ("an unfolded review file on main", "main", {
                "docs/volume_2_engineering_decisions/assets/review-ledger.d/b.tsv": "# x\n"}, "not folded")):
        got = numbers(branch, files)
        check(f"negative: {name} fails", got[0] == 1 and said in got[1], got)
finally:
    shutil.rmtree(root, ignore_errors=True)

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
