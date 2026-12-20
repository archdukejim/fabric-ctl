"""Which of the docs suite's checks apply to this checkout (decision 2.1.1.114, manual 3.1.2.10): a feature branch does
not commit the generated files or its new topics' numbers, so only a release's branches are held to them."""
import os
import re
import subprocess

from product_code import REPO

RELEASE = re.compile(r"(rc/.+|dev/\d+\.\d+\.\d+)")


def stage(branch, base=""):
    """Purpose: the stage a branch, or a pull request from it, is at.
    Inputs:  branch — its name, "" when the checkout is on none; base — a pull request's base branch, or "".
    Returns: "main" (main, a tag, or a pull request into main: everything, the ledger folded), "release" (rc/*,
             dev/<x.y.z>, or no branch: everything but the fold) or "branch" (any other: a feature branch).
    Fails:   never.
    Feeds:   docs_stage, scripts/dev/land.py."""
    if "main" in (branch, base):
        return "main"
    return "release" if not branch or RELEASE.fullmatch(branch) else "branch"


def current_branch():
    """Purpose: the branch checked out here.
    Inputs:  none.
    Returns: its name, or "" on a detached HEAD.
    Fails:   subprocess.CalledProcessError outside a git checkout.
    Feeds:   docs_stage, review_ledger.py."""
    return subprocess.run(["git", "-C", REPO, "branch", "--show-current"], capture_output=True, text=True,
                          check=True).stdout.strip()


def docs_stage(env=os.environ):
    """Purpose: the stage of this checkout: GitHub Actions says it in its environment (its checkout has no branch).
    Inputs:  env — the environment (GITHUB_ACTIONS, _REF_TYPE, _REF_NAME, _HEAD_REF, _BASE_REF).
    Returns: as stage.
    Fails:   as current_branch.
    Feeds:   gen_lib_doc.py, entrypoints.py, tests/docs/check_numbers.py."""
    if env.get("GITHUB_ACTIONS") != "true":
        return stage(current_branch())
    if env.get("GITHUB_REF_TYPE") == "tag":
        return "main"
    return stage(env.get("GITHUB_HEAD_REF") or env.get("GITHUB_REF_NAME", ""), env.get("GITHUB_BASE_REF", ""))
