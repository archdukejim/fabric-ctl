#!/usr/bin/env python3
"""The review ledger: every file in the repository, when it was last reviewed against the code and docs, and the git
blob hash of the content that was reviewed. docs/volume_2_engineering_decisions/assets/review-ledger.tsv holds it, with
review-ledger.d/<branch>.tsv beside it for what each branch reviewed since the last release (decision 2.1.1.114).

    python3 scripts/docs/review_ledger.py                  report; exit 1 if a file was never reviewed
    python3 scripts/docs/review_ledger.py --changed        list files changed since their review
    python3 scripts/docs/review_ledger.py --mark FILE...   record FILEs as reviewed now, in this branch's file
    python3 scripts/docs/review_ledger.py --fold           on rc/<version>: move the branches' files into the ledger
    python3 scripts/docs/review_ledger.py --prune          drop the ledger's entries of files that no longer exist

A file missing from the ledger fails the docs suite: nothing ships
uninspected. A file changed since its review is reported, not failed —
re-mark it once the change has been reviewed. A file counts as reviewed when any row for it has its present blob, so the
order of the rows, and which branch merged first, never hides a review.
"""
import datetime
import os
import subprocess
import sys

from docs_stage import current_branch
from product_code import REPO, tracked_files

LEDGER_PATH = "docs/volume_2_engineering_decisions/assets/review-ledger.tsv"
BRANCHES = LEDGER_PATH[:-len(".tsv")] + ".d/"
UNTRACKED = (LEDGER_PATH, BRANCHES, "docs/pending/")       # left out: the ledger itself, and topics not yet landed
HEAD = "# path\tblob (git hash-object of the reviewed content)\treviewed (UTC date)\tnote\n"


def blobs(paths):
    """Purpose: the git blob hashes of files' current content.
    Inputs:  paths — repository-relative, existing files.
    Returns: {path: 40-character hex hash} (what `git hash-object` prints).
    Fails:   subprocess.CalledProcessError if a file cannot be read.
    Feeds:   check, mark, fold."""
    if not paths:
        return {}
    names = "".join(f"{p}\n" for p in paths).encode()
    out = subprocess.run(["git", "-C", REPO, "hash-object", "--stdin-paths"], input=names, capture_output=True,
                         check=True).stdout.decode().split()
    return dict(zip(paths, out))


def load(path=LEDGER_PATH):
    """Purpose: the entries of one ledger file.
    Inputs:  path — the ledger or a branch's file, repository-relative (absent = empty).
    Returns: {path: (blob, date, note)}.
    Fails:   ValueError on a malformed line (fewer than 3 tab-separated fields).
    Feeds:   rows, mark, fold, main."""
    out = {}
    if os.path.exists(os.path.join(REPO, path)):
        with open(os.path.join(REPO, path), encoding="utf-8") as f:
            for line in f:
                if line.startswith("#") or not line.strip():
                    continue
                parts = line.rstrip("\n").split("\t")
                if len(parts) < 3:
                    raise ValueError(f"{path}: malformed line: {line!r}")
                out[parts[0]] = (parts[1], parts[2], parts[3] if len(parts) > 3 else "")
    return out


def rows():
    """Purpose: every review of every file, from the ledger and the branches' files.
    Inputs:  none.
    Returns: {path: [(blob, date, note), ...]}.
    Fails:   as load.
    Feeds:   check, fold."""
    out = {}
    for source in [LEDGER_PATH, *tracked_files(BRANCHES)]:
        for path, entry in load(source).items():
            out.setdefault(path, []).append(entry)
    return out


def save(entries, path=LEDGER_PATH):
    """Purpose: write a ledger file, sorted by path.
    Inputs:  entries — {path: (blob, date, note)}; path — where, repository-relative.
    Returns: None.
    Fails:   OSError if the file cannot be written.
    Feeds:   — (the ledger file)."""
    os.makedirs(os.path.dirname(os.path.join(REPO, path)), exist_ok=True)
    with open(os.path.join(REPO, path), "w", encoding="utf-8", newline="\n") as f:
        f.write(HEAD)
        for name in sorted(entries):
            b, d, note = entries[name]
            f.write(f"{name}\t{b}\t{d}\t{note}\n")


def check():
    """Purpose: which files were never reviewed, and which changed since.
    Inputs:  none.
    Returns: (never reviewed, changed since review) — two sorted path lists.
    Fails:   as blobs and load.
    Feeds:   main, scripts/dev/land.py."""
    never, changed, known = [], [], rows()
    for path, blob in blobs(reviewable()).items():
        if path not in known:
            never.append(path)
        elif all(entry[0] != blob for entry in known[path]):
            changed.append(path)
    return never, changed


def reviewable():
    """Purpose: the files the ledger covers: every one but UNTRACKED.
    Inputs:  none.
    Returns: sorted repository-relative paths.
    Fails:   as tracked_files.
    Feeds:   check, main."""
    return [p for p in tracked_files() if not p.startswith(UNTRACKED)]


def mark(paths, branch):
    """Purpose: record files as reviewed now, as they are, in a branch's own file.
    Inputs:  paths — repository-relative; branch — the branch's name.
    Returns: the repository-relative path of the branch's file.
    Fails:   as blobs, load and save.
    Feeds:   main, scripts/dev/land.py."""
    own = f"{BRANCHES}{branch.replace('/', '-')}.tsv"
    today = datetime.datetime.now(datetime.timezone.utc).date().isoformat()
    entries, notes = load(own), load()
    for path, blob in blobs(sorted(paths)).items():
        entries[path] = (blob, today, entries.get(path, notes.get(path, ("", "", "")))[2])
    save(entries, own)
    return own


def fold():
    """Purpose: move the branches' files into the ledger: for each path the row of its present content, else the latest.
    Inputs:  none.
    Returns: how many files were folded (their rows of files that are gone are dropped).
    Fails:   as rows, blobs and save; OSError if a branch's file cannot be deleted.
    Feeds:   main."""
    sources, entries, known = tracked_files(BRANCHES), load(), rows()
    touched = sorted({p for s in sources for p in load(s)} & set(reviewable()))
    for path, blob in blobs(touched).items():
        entries[path] = max(known[path], key=lambda entry: (entry[0] == blob, entry[1]))
    save(entries)
    for source in sources:
        os.remove(os.path.join(REPO, source))
    return len(sources)


def main(argv):
    """Purpose: report on, update, fold or prune the ledger.
    Inputs:  argv — [], ["--changed"], ["--mark", files…], ["--fold"] or ["--prune"].
    Returns: exit status: 0 fine; 1 files never reviewed (report mode), a --mark of a file that does not exist or on
             main or no branch, a --fold off a release candidate.
    Fails:   as check, mark, fold and save.
    Feeds:   tests/docs/run.py."""
    if argv[:1] == ["--mark"]:
        branch = current_branch()
        if branch in ("", "main"):
            print(f"--mark writes the branch's own file: check out a branch first (this is {branch or 'no branch'})")
            return 1
        paths = [os.path.relpath(os.path.abspath(p), REPO).replace(os.sep, "/") for p in argv[1:]]
        for path in paths:
            if not os.path.isfile(os.path.join(REPO, path)):
                print(f"no such file: {path}")
                return 1
        own = mark(paths, branch)
        print(f"marked {len(paths)} file(s) reviewed, in {own}")
        return 0
    if argv[:1] == ["--fold"]:
        if not current_branch().startswith("rc/"):
            print("--fold runs on a release candidate's branch, rc/<version>, only (2.1.1.114)")
            return 1
        print(f"folded {fold()} branch file(s) into the ledger")
        return 0
    if argv[:1] == ["--prune"]:
        entries, live = load(), set(tracked_files())
        gone = sorted(set(entries) - live)
        save({p: e for p, e in entries.items() if p in live})
        print(f"pruned {len(gone)} entr{'y' if len(gone) == 1 else 'ies'}: " + ", ".join(gone))
        return 0
    never, changed = check()
    if "--changed" in argv:
        for p in changed:
            print(p)
        return 0
    for p in never:
        print(f"never reviewed: {p}")
    total = len(reviewable())
    print(f"{total - len(never)}/{total} files reviewed; {len(changed)} changed since their review")
    return 1 if never else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
