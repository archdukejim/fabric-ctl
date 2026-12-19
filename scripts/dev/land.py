#!/usr/bin/env python3
"""Land a finished feature branch on the release's branch (decision 2.1.1.114, manual 3.1.4.3): merge it, number its new
topics, regenerate the generated files, run the docs suite on the result (and lint, where there is Docker), push. The
push is the lock: if another branch landed first it is refused, and this starts again from what is there now. Nothing is
pushed unless all of it passed, and the checkout is then as it was.

    python3 scripts/dev/land.py <branch>          in a clean checkout of dev/<x.y.z>
    python3 scripts/dev/land.py <branch> --fix    the branch repairs the release's branch, whose own CI is red
"""
import argparse
import os
import shutil
import subprocess
import sys

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO, "scripts", "docs"))
from branch_ci import branch_ci  # noqa: E402
from docs_stage import RELEASE, current_branch  # noqa: E402
from number_topics import number_topics  # noqa: E402
from pending_topics import pending_topics, subchapter_file  # noqa: E402
from review_ledger import UNTRACKED, blobs, check, mark, reviewable, rows  # noqa: E402

REMOTE = "origin"
TRIES = 5
GENERATORS = ("gen_lib_doc.py", "entrypoints.py")
DOCS = [sys.executable, "tests/docs/run.py"]
LINT = [shutil.which("bash") or "bash", "tests/lint/run.sh"]


class Refused(Exception):
    """The branch does not land; the message says why."""


def git(*args):
    """Purpose: run git in this checkout.
    Inputs:  args — git's arguments.
    Returns: its output, stripped.
    Fails:   subprocess.CalledProcessError, with git's own message in stderr.
    Feeds:   every step here."""
    return subprocess.run(["git", "-C", REPO, *args], capture_output=True, text=True, encoding="utf-8",
                          check=True).stdout.strip()


def require_green(branch, release, fix, ci):
    """Purpose: refuse a branch whose CI is not green, or a release's branch that is broken.
    Inputs:  branch, release — branch names; fix — the branch repairs the release's; ci — commit -> verdict.
    Returns: None.
    Fails:   Refused; as ci.
    Feeds:   land."""
    state = ci(git("rev-parse", f"{REMOTE}/{branch}"))
    if state != "green":
        raise Refused(f"CI on {branch} is not green ({state}): the suites must have run and passed on its last commit")
    for commit in [] if fix else git("rev-list", "--first-parent", "-20", f"{REMOTE}/{release}").split():
        state = ci(commit)
        if state == "failed":
            raise Refused(f"CI failed on {release} at {commit[:9]}: nothing lands until it is fixed "
                          "(--fix lands the branch that fixes it)")
        if state == "green":
            return


def merge(branch):
    """Purpose: merge the branch into the working tree, uncommitted.
    Inputs:  branch — its name on the remote.
    Returns: None.
    Fails:   Refused when it is merged already or conflicts (naming the files).
    Feeds:   land."""
    if subprocess.run(["git", "-C", REPO, "merge-base", "--is-ancestor", f"{REMOTE}/{branch}", "HEAD"]).returncode == 0:
        raise Refused(f"{branch} is merged already")
    done = subprocess.run(["git", "-C", REPO, "merge", "--no-ff", "--no-commit", f"{REMOTE}/{branch}"],
                          capture_output=True, text=True, encoding="utf-8")
    if done.returncode:
        files = git("diff", "--name-only", "--diff-filter=U").split("\n")
        raise Refused(f"{branch} conflicts in {', '.join(files)}: merge the release's branch into it and push"
                      if files != [""] else f"git cannot merge {branch}: {done.stderr.strip() or done.stdout.strip()}")


def finish(release):
    """Purpose: number the merged topics, regenerate, and keep the reviews of what only this command rewrote.
    Inputs:  release — the release's branch, whose ledger file takes the marks.
    Returns: {token: number}. Everything is staged.
    Fails:   Refused when a pending topic is malformed or a generator fails.
    Feeds:   land."""
    never, changed = check()
    reviewed, known = set(reviewable()) - set(never) - set(changed), rows()
    topics = {t["path"]: t["subchapter"] for t in pending_topics()[0].values()}
    # a subchapter keeps its review only if each topic it gains was reviewed (--mark) on its branch
    reviewed -= {subchapter_file(topics[p]) for p, blob in blobs(list(topics)).items()
                 if all(entry[0] != blob for entry in known.get(p, []))}
    try:
        numbers, written, removed = number_topics(REMOTE)
    except ValueError as e:
        raise Refused(str(e)) from e
    if removed:
        git("add", "--", *sorted(removed))
    for script in GENERATORS:
        done = subprocess.run([sys.executable, f"scripts/docs/{script}"], cwd=REPO, capture_output=True, text=True,
                              encoding="utf-8")
        if done.returncode:
            raise Refused(f"{script} fails on the merged result:\n{(done.stdout + done.stderr).strip()[-2000:]}")
    changed_now = git("diff", "--name-only"), git("ls-files", "--others", "--exclude-standard")
    generated = {path for names in changed_now for path in names.split("\n")} - written - {""}
    # a generated file's review is its source's; a rewritten one keeps the review it had
    keep = {p for p in generated | (written & reviewed) if not p.startswith(UNTRACKED)}
    touched = generated | written
    if keep:
        touched.add(mark(keep, release))
    if touched:
        git("add", "--", *sorted(touched))
    return numbers


def has_docker():
    """Purpose: whether the lint suite can run here: its tools are container images.
    Inputs:  none.
    Returns: bool: a docker command is installed (one that does not work fails the lint suite, and so the landing).
    Fails:   never.
    Feeds:   run_suites."""
    return shutil.which("docker") is not None


def run_suites():
    """Purpose: the docs and lint suites on the merged result; without Docker, lint is left to CI, said in the output.
    Inputs:  none.
    Returns: None.
    Fails:   Refused when one fails, with the end of its output.
    Feeds:   land."""
    docker = has_docker()
    if not docker:
        print("no Docker here: lint was not run on the merged result. CI runs it after the push: watch it")
    for cmd in (DOCS, LINT) if docker else (DOCS,):
        done = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True, encoding="utf-8", errors="replace")
        if done.returncode:
            raise Refused(f"{cmd[-1]} fails on the merged result:\n{(done.stdout + done.stderr).strip()[-3000:]}")


def land(branch, fix=False, ci=branch_ci):
    """Purpose: land a branch, starting again while others land first.
    Inputs:  branch — its name on the remote; fix — see require_green; ci — commit -> verdict (GitHub's, but in tests).
    Returns: (the new commit, {token: number}).
    Fails:   Refused, with the checkout as it was and nothing pushed; subprocess.CalledProcessError if git or gh fails.
    Feeds:   main."""
    release = current_branch()
    if not release.startswith("dev/") or not RELEASE.fullmatch(release):
        raise Refused(f"check out the release's branch, dev/<x.y.z>, first (this is {release or 'no branch'})")
    if git("status", "--porcelain"):
        raise Refused("the checkout has changes: commit or remove them first")
    for _ in range(TRIES):
        git("fetch", "--prune", REMOTE)
        if not git("branch", "--remotes", "--list", f"{REMOTE}/{branch}"):
            raise Refused(f"{REMOTE} has no branch {branch}: push it first")
        if git("rev-list", f"{REMOTE}/{release}..HEAD"):
            raise Refused(f"{release} has commits that are not on {REMOTE}: push or drop them first")
        git("merge", "--ff-only", f"{REMOTE}/{release}")
        start = git("rev-parse", "HEAD")
        landed = False
        try:
            require_green(branch, release, fix, ci)
            merge(branch)
            numbers = finish(release)
            run_suites()
            lines = "".join(f"Numbered: {token} = {number}\n" for token, number in numbers.items())
            git("commit", "-m", f"Land {branch} on {release}" + (f"\n\n{lines}" if lines else ""))
            push = subprocess.run(["git", "-C", REPO, "push", REMOTE, f"HEAD:refs/heads/{release}"],
                                  capture_output=True, text=True, encoding="utf-8")
            landed = push.returncode == 0
            if landed:
                return git("rev-parse", "HEAD"), numbers
        finally:
            if not landed:                          # only this command's own work: the checkout was clean
                git("add", "--all", "--", "docs", "scripts", "tests")
                git("reset", "--hard", start)
        if git("ls-remote", REMOTE, f"refs/heads/{release}").split("\t")[0] == start:
            raise Refused(f"the push was refused, and not because another branch landed:\n{push.stderr.strip()}")
        print(f"another branch landed on {release} first: starting again")
    raise Refused(f"other branches landed first {TRIES} times: run it again")


def main(argv):
    """Purpose: the command.
    Inputs:  argv — the arguments.
    Returns: exit status: 0 landed, 1 refused (why, on stderr).
    Fails:   never for a refusal; a failed git or gh command is reported as one.
    Feeds:   the agent or person landing a branch."""
    parser = argparse.ArgumentParser(description="Land a feature branch on dev/<x.y.z> (manual 3.1.4.3).")
    parser.add_argument("branch")
    parser.add_argument("--fix", action="store_true", help="the branch repairs the release's branch, whose CI is red")
    args = parser.parse_args(argv)
    try:
        commit, numbers = land(args.branch, args.fix)
    except Refused as e:
        print(f"not landed: {e}", file=sys.stderr)
        return 1
    except (OSError, subprocess.CalledProcessError) as e:
        print(f"not landed: {e}\n{(getattr(e, 'stderr', '') or '').strip()}", file=sys.stderr)
        return 1
    print(f"landed {args.branch} as {commit[:9]}")
    for token, number in numbers.items():
        print(f"  {token} is {number}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
