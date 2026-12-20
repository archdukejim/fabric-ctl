"""CI: which suites, architectures and sandbox a run of suites.yml needs (decision 2.1.1.113, manual 3.1.2.4): the full
set for main and rc branches, amd64 only for a development branch, only DOCS_SUITES when all it changes is docs/.
    python3 scripts/ci/plan_suites.py     (GitHub's environment; writes arches, suites, sandbox to $GITHUB_OUTPUT)"""
import json
import os
import subprocess
import sys

ARCHES = ["amd64", "arm64"]
# one CI job each; "render nginx": nginx checks what render wrote, so the two run in one job
SUITES = ["docs", "deploy", "consent", "backup", "render nginx", "zone", "zones", "webui", "pki", "federation",
          "resolver", "ntp", "openbao", "fluentbit", "kea", "ipam", "settings", "freeradius", "samba", "keycloak",
          "hardening", "images"]
DOCS_SUITES = ["docs", "consent"]       # consent reads the setup site's guides from Volume 4


def plan(event, branch, base, open_bases, files, sandbox_asked):
    """Purpose: what a run of suites.yml does.
    Inputs:  event — GitHub's event name; branch — the branch pushed to; base — a pull request's base branch;
             open_bases — list of str, the bases of the pushed branch's open pull requests; files — the paths the whole
             branch or pull request changes, None when unknown; sandbox_asked — a run by hand wants the sandbox.
    Returns: dict: arches and suites (lists, both empty when another run covers the commit), sandbox (bool), why (str).
    Fails:   never.
    Feeds:   main, tests/docs/check_ci_suites.py."""
    def full(sandbox, why):
        return {"arches": ARCHES, "suites": SUITES, "sandbox": sandbox, "why": why}

    if event == "schedule":
        return full(True, "nightly: the full set")
    if event == "workflow_dispatch":
        return full(sandbox_asked, "by hand: both architectures")
    if event == "pull_request" and base == "main":
        return full(True, "a pull request into main: the full set")
    if event == "push" and branch == "main":
        return full(False, "main: both architectures")
    rc = branch.startswith("rc/")
    if event == "push" and ("main" in open_bases if rc else open_bases):
        return {"arches": [], "suites": [], "sandbox": False, "why": "the branch's open pull request runs the suites"}
    if event == "push" and rc:
        return full(True, "a release candidate: the full set")
    if files and all(f.startswith("docs/") for f in files):
        return {"arches": ["amd64"], "suites": DOCS_SUITES, "sandbox": False, "why": "only docs/ changes"}
    return {"arches": ["amd64"], "suites": SUITES, "sandbox": False, "why": "a development branch: amd64"}


def _output(cmd):
    """Purpose: a command's output, or None when it fails: the caller then runs more, never less.
    Inputs:  cmd — list of str.
    Returns: str or None (the error printed).
    Fails:   never.
    Feeds:   open_pull_bases, changed_files."""
    try:
        return subprocess.run(cmd, check=True, capture_output=True, text=True, encoding="utf-8").stdout
    except (OSError, subprocess.CalledProcessError) as e:
        print(f"::warning::{cmd[0]}: {getattr(e, 'stderr', None) or e}")
        return None


def open_pull_bases(repo, branch):
    """Purpose: the base branches of a branch's open pull requests.
    Inputs:  repo — owner/name; branch — str.
    Returns: list of str; empty when there are none or GitHub cannot say.
    Fails:   never.
    Feeds:   main."""
    out = _output(["gh", "api", "--method", "GET", f"repos/{repo}/pulls", "-f", "state=open",
                   "-f", f"head={repo.split('/')[0]}:{branch}", "--jq", ".[].base.ref"])
    return (out or "").split()


def changed_files(base):
    """Purpose: every path HEAD changes since it left a branch; a moved file counts at both paths.
    Inputs:  base — the branch it is compared with, on origin.
    Returns: list of str, or None when git cannot say.
    Fails:   never.
    Feeds:   main."""
    out = _output(["git", "diff", "--name-only", "--no-renames", "-z", f"origin/{base}...HEAD"])
    return None if out is None else [f for f in out.split("\0") if f]


def main():
    """Purpose: plan this run from GitHub's environment and hand it to the workflow's jobs.
    Inputs:  none (GITHUB_EVENT_NAME, GITHUB_REF_NAME, GITHUB_BASE_REF, GITHUB_REPOSITORY, SANDBOX, GITHUB_OUTPUT).
    Returns: 0.
    Fails:   KeyError outside GitHub Actions; OSError writing the output.
    Feeds:   .github/workflows/suites.yml (job plan)."""
    env = os.environ
    event, branch, base = env["GITHUB_EVENT_NAME"], env["GITHUB_REF_NAME"], env.get("GITHUB_BASE_REF", "")
    open_bases = open_pull_bases(env["GITHUB_REPOSITORY"], branch) if event == "push" else []
    chosen = plan(event, branch, base, open_bases, changed_files(base or "main"), env.get("SANDBOX") == "true")
    with open(env["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
        for key in ("arches", "suites", "sandbox"):
            f.write(f"{key}={json.dumps(chosen[key])}\n")
    print(f"{chosen['why']}: {len(chosen['suites'])} suite(s) on {' and '.join(chosen['arches']) or 'nothing'}, "
          f"sandbox {'yes' if chosen['sandbox'] else 'no'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
