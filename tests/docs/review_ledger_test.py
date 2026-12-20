#!/usr/bin/env python3
"""The review ledger's branch files (scripts/docs/review_ledger.py, decision 2.1.1.114), in a scratch git repository.
    python3 tests/docs/review_ledger_test.py"""
import os
import shutil
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LEDGER = "docs/volume_2_engineering_decisions/assets/review-ledger.tsv"
OWN = LEDGER[:-4] + ".d"
PASS = FAIL = 0
root = tempfile.mkdtemp(prefix="fabric-ledger-")


def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"PASS {name}")
    else:
        FAIL += 1
        print(f"FAIL {name} {str(detail)[:600]}")


def put(path, text):
    os.makedirs(os.path.dirname(os.path.join(root, path)), exist_ok=True)
    with open(os.path.join(root, path), "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def on(branch):
    subprocess.run(["git", "-C", root, "symbolic-ref", "HEAD", f"refs/heads/{branch}"], check=True)


def ledger(*args):
    done = subprocess.run([sys.executable, "scripts/docs/review_ledger.py", *args], cwd=root, capture_output=True,
                          text=True, encoding="utf-8")
    return done.returncode, done.stdout.strip() + done.stderr.strip()


try:
    subprocess.run(["git", "init", "-q", root], check=True)
    put(".git/info/exclude", "__pycache__/\n")          # as .gitignore does: the scripts run from here
    for script in ("docs_stage.py", "product_code.py", "review_ledger.py"):
        put(f"scripts/docs/{script}", "")
        shutil.copy(os.path.join(REPO, "scripts/docs", script), os.path.join(root, "scripts/docs", script))
    put("a.txt", "one\n")
    put("b.txt", "one\n")
    check("negative: a file never reviewed fails the report", ledger()[0] == 1 and "never reviewed: a.txt" in ledger()[1])
    on("claude/one")
    scripts = [f"scripts/docs/{s}" for s in ("docs_stage.py", "product_code.py", "review_ledger.py")]
    got = ledger("--mark", "a.txt", "b.txt", *scripts)
    check("--mark writes the branch's own file and leaves the ledger alone",
          got[0] == 0 and os.listdir(os.path.join(root, OWN)) == ["claude-one.tsv"]
          and not os.path.exists(os.path.join(root, LEDGER)) and ledger()[0] == 0, got)
    put("a.txt", "two\n")
    check("a file changed since its review is reported, not failed", ledger("--changed")[1] == "a.txt" and ledger()[0] == 0)
    on("a/earlier-name")                     # read before claude-one's older row of the same file
    ledger("--mark", "a.txt")
    check("a review of the present content counts whichever file is read last", ledger("--changed")[1] == "")
    put("b.txt", "three\n")
    put("gone.txt", "x\n")
    ledger("--mark", "gone.txt")
    os.remove(os.path.join(root, "gone.txt"))
    before = ledger(), ledger("--changed")
    got = ledger("--fold")
    check("negative: --fold off a release candidate is refused, nothing moved",
          got[0] == 1 and len(os.listdir(os.path.join(root, OWN))) == 2, got)
    on("rc/1.0.0")
    got = ledger("--fold")
    with open(os.path.join(root, LEDGER), encoding="utf-8") as f:
        text = f.read()
    check("--fold moves every row into the ledger and changes no result; a deleted file's row is dropped",
          got[0] == 0 and not os.listdir(os.path.join(root, OWN)) and (ledger(), ledger("--changed")) == before
          and "gone.txt" not in text and before[1][1] == "b.txt", (got, before, ledger("--changed")))
    on("main")
    check("negative: --mark on main is refused", ledger("--mark", "a.txt")[0] == 1)
    on("claude/one")
    check("negative: --mark of a file that does not exist is refused", ledger("--mark", "nope.txt")[0] == 1)
finally:
    shutil.rmtree(root, ignore_errors=True)

print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
