"""What GitHub's CI says about a commit (decision 2.1.1.114, manual 3.1.4.3)."""
import subprocess

from product_code import REPO

PASSED = ("success", "neutral", "skipped")
# a job of every run of suites.yml, light or full, and lint.yml's: without both, CI did not check the commit
MUST_PASS = ("docs (amd64)", "lint")


def verdict(runs):
    """Purpose: one word for a commit's checks.
    Inputs:  runs — (name, status, conclusion) each, as GitHub gives them.
    Returns: "failed" (any check failed), "pending" (one is not finished), "none" (the suites or lint did not run,
             or were cancelled) or "green".
    Fails:   never.
    Feeds:   branch_ci."""
    done = [(name, conclusion) for name, status, conclusion in runs if status == "completed"]
    if any(conclusion not in (*PASSED, "cancelled") for _, conclusion in done):
        return "failed"
    if len(done) < len(runs):
        return "pending"
    if any(conclusion == "cancelled" for _, conclusion in done) or any((m, "success") not in done for m in MUST_PASS):
        return "none"
    return "green"


def branch_ci(commit):
    """Purpose: the state of a commit's checks on GitHub.
    Inputs:  commit — the full hash of a pushed commit.
    Returns: as verdict.
    Fails:   subprocess.CalledProcessError / OSError if gh is missing, not signed in, or GitHub cannot say.
    Feeds:   land.py."""
    out = subprocess.run(["gh", "api", "--paginate",
                          f"repos/{{owner}}/{{repo}}/commits/{commit}/check-runs?per_page=100", "--jq",
                          '.check_runs[] | [.name, .status, .conclusion // ""] | @tsv'],
                         cwd=REPO, capture_output=True, text=True, encoding="utf-8", check=True).stdout
    return verdict([tuple(line.split("\t")) for line in out.splitlines()])
