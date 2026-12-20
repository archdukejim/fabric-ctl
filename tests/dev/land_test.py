#!/usr/bin/env python3
"""Landing a branch (scripts/dev/land.py, decision 2.1.1.114, manual 3.1.4.3), on real git: a copy of this repository with
a bare remote, its real docs suite and generators. Stood in for: GitHub's verdict on a commit (a red or unfinished run
cannot be made on demand), and the lint suite, which needs Docker and has its own job.
    python3 tests/dev/land_test.py"""
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[:0] = [os.path.join(REPO, "scripts", "docs"), os.path.join(REPO, "scripts", "dev")]
from branch_ci import verdict  # noqa: E402
from pending_topics import REFERENCE  # noqa: E402
from product_code import tracked_files  # noqa: E402

# the checkouts here are on real branches: CI's own environment would name another one
ENV = {k: v for k, v in os.environ.items() if not k.startswith("GITHUB_")}
ENV.update(GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.com", GIT_COMMITTER_NAME="t", PYTHONUTF8="1",
           GIT_COMMITTER_EMAIL="t@example.com", GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
NEW = ".NEW-"                       # kept apart from its number, so this file holds no reference itself
DECISIONS = "docs/volume_2_engineering_decisions/2.1.1-product.md"
BRANCHES = "docs/volume_2_engineering_decisions/assets/review-ledger.d"
SUITE = "tests/docs/run.py"
PASS = FAIL = 0


def check(name, ok, detail=""):
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"PASS {name}", flush=True)
    else:
        FAIL += 1
        print(f"FAIL {name} {str(detail)[-1500:]}", flush=True)


def run(where, *cmd, ok=True):
    done = subprocess.run(cmd, cwd=where, env=ENV, capture_output=True, text=True, encoding="utf-8")
    if ok and done.returncode:
        raise RuntimeError(f"{cmd}: {done.stdout[-2000:]}{done.stderr[-2000:]}")
    return done


def git(where, *args):
    return run(where, "git", *args).stdout.strip()


def put(where, path, text, mode="w"):
    full = os.path.join(where, path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, mode, encoding="utf-8", newline="\n") as f:
        f.write(text)


def read(where, path):
    with open(os.path.join(where, path), encoding="utf-8") as f:
        return f.read()


def land(where, branch, *flags, ci="lambda commit: 'green'", docker=True):
    """Purpose: run the command, with GitHub's verdict given.
    Inputs:  where — the checkout; branch, flags — its arguments; ci — Python source of commit -> verdict;
             docker — whether the command finds Docker.
    Returns: the finished process.
    Fails:   never.
    Feeds:   the checks."""
    code = (f"import sys; sys.path.insert(0, 'scripts/dev'); import land; real = land.land; ci = {ci}; "
            "land.land = lambda b, f: real(b, f, ci); "
            f"land.has_docker = lambda: {docker}; sys.exit(land.main(sys.argv[1:]))")
    return run(where, sys.executable, "-c", code, branch, *flags, ok=False)


def branch(where, name, files, base="origin/dev/9.9.9", mark=()):
    """Purpose: a pushed feature branch.
    Inputs:  where — the author's checkout; name; files — {path: text}, a leading "+" on the path appends; base; mark —
             files to record as reviewed.
    Returns: None.
    Fails:   RuntimeError if git fails.
    Feeds:   the checks."""
    git(where, "fetch", "origin")
    git(where, "switch", "-c", name, "--no-track", base)
    for path, text in files.items():
        put(where, path.lstrip("+"), text, "a" if path.startswith("+") else "w")
    paths = [p.lstrip("+") for p in files]
    if mark:
        run(where, sys.executable, "scripts/docs/review_ledger.py", "--mark", *mark)
        paths.append(f"{BRANCHES}/{name.replace('/', '-')}.tsv")
    git(where, "add", "--", *paths)
    git(where, "commit", "-m", name)
    git(where, "push", "origin", name)


def topic(sub, name, body="Text.", title=None):
    return f"## {sub}{NEW}{name} {title or name}\n\n- **Decision:** {body}\n\n### {sub}{NEW}{name}.1 Why\n\nBecause.\n"


def unchanged(where, before):
    return (git(where, "rev-parse", "HEAD") == before and not git(where, "status", "--porcelain")
            and git(where, "ls-remote", "origin", "refs/heads/dev/9.9.9").startswith(before)
            and not os.path.exists(os.path.join(where, ".git", "MERGE_HEAD")))


def pure():
    good = [("docs (amd64)", "completed", "success"), ("lint", "completed", "success"), ("x", "completed", "skipped")]
    check("CI: every check passed or was skipped, and the suites ran: green", verdict(good) == "green")
    check("negative: CI: a failed, timed out, unfinished or cancelled run, or one without the suites or lint, is not green",
          [verdict(good + [("y", "completed", "failure")]), verdict(good + [("y", "completed", "timed_out")]),
           verdict(good + [("y", "queued", "")]), verdict(good + [("y", "completed", "cancelled")]),
           verdict(good[1:]), verdict(good[:1]), verdict([])]
          == ["failed", "failed", "pending", "none", "none", "none", "none"])


def main():
    root = tempfile.mkdtemp(prefix="fabric-land-")
    remote, author, lander = (os.path.join(root, d) for d in ("remote.git", "author", "lander"))
    try:
        # this repository as it is now, without topics still pending here, nor the references to them (a branch that
        # has some runs this test too: each becomes its subchapter's number); the lint suite needs Docker
        for path in tracked_files():
            if not path.startswith("docs/pending/"):
                os.makedirs(os.path.dirname(os.path.join(author, path)), exist_ok=True)
                shutil.copy(os.path.join(REPO, path), os.path.join(author, path))
                with open(os.path.join(author, path), "rb") as f:
                    raw = f.read()
                if NEW.encode() in raw and path != "tests/dev/land_test.py":
                    with open(os.path.join(author, path), "wb") as f:
                        f.write(REFERENCE.sub(lambda m: m[0].split(NEW)[0], raw.decode("utf-8")).encode("utf-8"))
        put(author, "tests/lint/run.sh", "#!/bin/bash\nexit 0\n")
        git(root, "init", "-q", "--bare", "-b", "main", remote)
        git(author, "init", "-q", "-b", "dev/9.9.9")
        git(author, "remote", "add", "origin", remote)
        for script in ("gen_lib_doc.py", "entrypoints.py"):     # a feature branch may have left these to its landing
            run(author, sys.executable, f"scripts/docs/{script}")
        git(author, "add", ".")
        every = [p for p in git(author, "ls-files").splitlines() if not p.startswith(BRANCHES[:-2])]
        run(author, sys.executable, "scripts/docs/review_ledger.py", "--mark", *every[:1])
        own = f"{BRANCHES}/dev-9.9.9.tsv"
        put(author, own, "".join(f"{p}\t{b}\t2026-01-01\t\n" for p, b in zip(every, run(
            author, "git", "hash-object", "--", *every).stdout.split())) if sys.platform != "win32" else "".join(
            f"{p}\t{b}\t2026-01-01\t\n" for b, p in (
                (line.split()[1], line.split("\t")[1]) for line in git(author, "ls-files", "-s").splitlines())))
        git(author, "add", ".")
        git(author, "commit", "-q", "-m", "base")
        git(author, "push", "-q", "origin", "dev/9.9.9", "dev/9.9.9:main")
        git(root, "clone", "-q", "-b", "dev/9.9.9", remote, lander)
        top = max(int(n) for n in re.findall(r"^## 2\.1\.1\.(\d+)", read(author, DECISIONS), re.M))

        # a number used only on a release candidate is taken
        git(author, "switch", "-q", "-c", "rc/9.9.8")
        put(author, DECISIONS, f"\n## 2.1.1.{top + 1} Only on the release candidate\n\nText.\n", "a")
        git(author, "commit", "-q", "-m", "rc", "--", DECISIONS)
        git(author, "push", "-q", "origin", "rc/9.9.8")

        fn = '"""{0}."""\n\n\ndef {0}():\n    """Purpose: a test.\n    Inputs:  none.\n    Returns: None.\n' \
             '    Fails:   never.\n    Feeds:   —."""\n'
        readme = read(author, "src/fabriclib/common/README.md")
        light = f"2.1.1{NEW}ci-light"
        branch(author, "claude/one", {
            f"docs/pending/claude-one/2.1.1{NEW}ci.md": topic("2.1.1", "ci", f"See {light} and 2.1.1{NEW}ci."),
            f"docs/pending/claude-one/{light}.md": topic(
                "2.1.1", "ci-light", f"See [here](2.1.1-product.md#211new-ci-light-ci-light) and {light}.1."),
            "src/fabriclib/common/land_one.py": fn.format("land_one"),
            "src/fabriclib/common/README.md": readme + "\n`land_one.py`\n",
            "+README.md": "\n"},
            mark=["src/fabriclib/common/land_one.py", "src/fabriclib/common/README.md", "README.md",
                  f"docs/pending/claude-one/2.1.1{NEW}ci.md", f"docs/pending/claude-one/{light}.md"])
        branch(author, "claude/two", {
            f"docs/pending/claude-two/2.1.1{NEW}two.md": topic("2.1.1", "two"),
            f"docs/pending/claude-two/4.3.6{NEW}try.md": topic("4.3.6", "try"),
            "src/fabriclib/consent/land_two.py": fn.format("land_two"),
            "src/fabriclib/consent/README.md": read(author, "src/fabriclib/consent/README.md") + "\n`land_two.py`\n"},
            mark=["src/fabriclib/consent/land_two.py", "src/fabriclib/consent/README.md", "README.md"])
        check("the docs suite passes on a feature branch with pending topics and nothing regenerated",
              run(author, sys.executable, SUITE, ok=False).returncode == 0, run(author, sys.executable, SUITE, ok=False).stdout)

        one = land(lander, "claude/one")
        check("a branch lands", one.returncode == 0, one.stdout + one.stderr)
        two = land(lander, "claude/two")
        check("a second one, adding to the same subchapter and reviewing the same file, lands with no conflict",
              two.returncode == 0, two.stdout + two.stderr)
        text = read(lander, DECISIONS)
        numbers = re.findall(r"^## 2\.1\.1\.(\d+) (\S+)$", text, re.M)[-3:]
        check("each topic has the next number, after the one used only on the release candidate", numbers == [
            (str(top + 2), "ci"), (str(top + 3), "ci-light"), (str(top + 4), "two")], numbers)
        check("each is in the topic list, and in the index that lists its subchapter's topics",
              all(f"\n- 2.1.1.{n} {name}\n" in text.split("\n## ")[0] for n, name in numbers)
              and re.search(r"^  - 4\.3\.6\.\d+ try$", read(lander, "docs/volume_4_operations/README.md"), re.M))
        check("references, sub-topics and anchors are replaced, whole names only", all(s in text for s in (
            f"See 2.1.1.{top + 3} and 2.1.1.{top + 2}.", f"#211{top + 3}-ci-light) and 2.1.1.{top + 3}.1.",
            f"### 2.1.1.{top + 3}.1 Why")))
        log = git(lander, "log", "-2", "--format=%B")
        check("the commits say which number each name became", f"Numbered: {light} = 2.1.1.{top + 3}" in log, log)
        check("both new functions are in the reference, and nothing is left pending",
              all(f"land_{n}" in read(lander, "scripts/docs/lib_doc_numbers.tsv") for n in ("one", "two"))
              and not os.path.exists(os.path.join(lander, "docs/pending")))
        suite = run(lander, sys.executable, SUITE, ok=False)
        check("the strict docs suite passes on the release's branch", suite.returncode == 0, suite.stdout)
        state = run(lander, sys.executable, "scripts/docs/review_ledger.py", "--changed").stdout.split()
        check("every review is kept; only the subchapters that took an unreviewed topic are to be reviewed",
              state == [DECISIONS, next(p for p in git(lander, "ls-files").splitlines() if "/4.3.6-" in p)], state)
        check("what landed is what the remote has", unchanged(lander, git(lander, "rev-parse", "HEAD")))

        # two at once: another lands between this one's fetch and its push
        branch(author, "claude/three", {f"docs/pending/claude-three/2.1.1{NEW}three.md": topic("2.1.1", "three")})
        branch(author, "claude/four", {f"docs/pending/claude-four/2.1.1{NEW}four.md": topic("2.1.1", "four")})
        second = os.path.join(root, "second")
        git(root, "clone", "-q", "-b", "dev/9.9.9", remote, second)
        hook = os.path.join(lander, ".git", "hooks", "pre-push")
        put(lander, ".git/hooks/pre-push", "#!/bin/sh\nrm -f \"$0\"\n"
            f"git push -q '{remote.replace(os.sep, '/')}' refs/remotes/rival/dev/9.9.9:refs/heads/dev/9.9.9\n")
        os.chmod(hook, os.stat(hook).st_mode | stat.S_IEXEC)
        won = land(second, "claude/four")
        before = git(lander, "rev-parse", "HEAD")
        git(lander, "fetch", "-q", second, "dev/9.9.9:refs/remotes/rival/dev/9.9.9")
        git(second, "push", "-q", "--force", "origin", f"{before}:refs/heads/dev/9.9.9")        # not landed yet, then
        three = land(lander, "claude/three")
        found = re.findall(r"^## 2\.1\.1\.(\d+) (three|four)$", read(lander, DECISIONS), re.M)
        check("two landings at once: the later push is refused, it starts again and takes the next number",
              won.returncode == 0 and three.returncode == 0 and "starting again" in three.stdout
              and found == [(str(top + 5), "four"), (str(top + 6), "three")], (found, three.stdout, three.stderr))

        # refusals: nothing pushed, the checkout as it was
        before = git(lander, "rev-parse", "HEAD")
        line = "# tests/dev\n"
        changed = {"tests/dev/README.md": read(author, "tests/dev/README.md").replace(line, line + "\nTheirs.\n")}
        branch(author, "claude/conflict", changed, base="origin/rc/9.9.8")
        branch(author, "claude/rival", {p: t.replace("Theirs", "Ours") for p, t in changed.items()})
        branch(author, "claude/nowhere", {f"docs/pending/x/9.9.9{NEW}lost.md": topic("9.9.9", "lost")})
        branch(author, "claude/broken", {"src/fabriclib/common/undocumented.py": "def undocumented():\n    pass\n"})
        branch(author, "claude/fine", {"+README.md": "\n"})
        for name, ci, said, what in (
                ("claude/fine", "lambda commit: 'failed'", "CI on claude/fine is not green", "a branch whose CI is red"),
                ("claude/fine", "lambda commit: 'pending'", "not green (pending)", "a branch whose CI is not finished"),
                ("claude/fine", f"lambda commit: 'failed' if commit == '{before}' else 'green'", "nothing lands until",
                 "a red release branch"),
                ("claude/nowhere", "lambda commit: 'green'", "no subchapter 9.9.9", "a topic for no subchapter"),
                ("claude/broken", "lambda commit: 'green'", "fails on the merged result", "a failing docs suite"),
                ("claude/one", "lambda commit: 'green'", "merged already", "a branch merged already"),
                ("claude/none", "lambda commit: 'green'", "has no branch", "a branch that was never pushed")):
            done = land(lander, name, ci=ci)
            check(f"negative: {what}: refused, nothing pushed, the checkout as it was",
                  done.returncode == 1 and said in done.stderr and unchanged(lander, before), done.stdout + done.stderr)
        put(lander, "stray.txt", "mine\n")
        done = land(lander, "claude/fine")
        check("negative: a dirty checkout: refused, the stray file left alone",
              done.returncode == 1 and "has changes" in done.stderr and read(lander, "stray.txt") == "mine\n", done.stderr)
        os.remove(os.path.join(lander, "stray.txt"))
        git(lander, "switch", "-q", "-c", "claude/elsewhere")
        done = land(lander, "claude/fine")
        check("negative: off the release's branch: refused", done.returncode == 1 and "check out the release" in done.stderr)
        git(lander, "switch", "-q", "dev/9.9.9")
        put(remote, "hooks/pre-receive", "#!/bin/sh\necho 'not allowed here' >&2\nexit 1\n")
        os.chmod(os.path.join(remote, "hooks/pre-receive"), 0o755)
        done = land(lander, "claude/fine")
        check("negative: a push refused for another reason is not tried again, and says why", done.returncode == 1
              and "not allowed here" in done.stderr and unchanged(lander, before), done.stdout + done.stderr)
        os.remove(os.path.join(remote, "hooks/pre-receive"))
        done = land(lander, "claude/rival", "--fix", ci=f"lambda commit: 'failed' if commit == '{before}' else 'green'")
        check("--fix lands the branch that repairs a red release branch", done.returncode == 0, done.stderr)
        before = git(lander, "rev-parse", "HEAD")
        branch(author, "claude/unlinted", {"tests/lint/run.sh": "#!/bin/bash\necho lint says no\nexit 1\n"})
        done = land(lander, "claude/unlinted")
        check("negative: lint fails on the merged result: refused", done.returncode == 1 and "lint says no" in done.stderr
              and unchanged(lander, before), done.stdout + done.stderr)
        done = land(lander, "claude/unlinted", docker=False)
        check("without Docker lint is left to CI, and the output says so", done.returncode == 0
              and "lint was not run" in done.stdout, done.stdout + done.stderr)
        before = git(lander, "rev-parse", "HEAD")
        done = land(lander, "claude/conflict")
        check("negative: a conflict: refused, naming the file", done.returncode == 1 and "tests/dev/README.md" in done.stderr
              and unchanged(lander, before), done.stdout + done.stderr)
    finally:
        def writable(func, path, _):
            os.chmod(path, stat.S_IWRITE)
            func(path)
        shutil.rmtree(root, onerror=writable)


pure()
main()
print(f"\n{PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
