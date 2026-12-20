#!/usr/bin/env python3
"""The manual's topic numbers (decision 2.1.1.114, manual 3.1.4.3): each is used once, as two branches that both took the
next one would not leave them; pending topics are well formed and every reference to one names one. A release's branch has
none left, and main, or a pull request into it, has its review ledger folded.

    python3 tests/docs/check_numbers.py     exit 1 if any problem
"""
import collections
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                                "scripts", "docs"))
from docs_stage import docs_stage  # noqa: E402
from pending_topics import PENDING, REFERENCE, pending_topics  # noqa: E402
from product_code import REPO, tracked_files  # noqa: E402
from review_ledger import BRANCHES  # noqa: E402


def _text(path):
    try:
        with open(os.path.join(REPO, path), encoding="utf-8") as f:
            return f.read()
    except UnicodeDecodeError:          # a picture or a font holds no reference
        return ""


def used_twice():
    """Purpose: the numbers more than one heading of the manual has.
    Inputs:  none (docs/volume_*/, code fences left out).
    Returns: problems, one per number, naming the files.
    Fails:   OSError if a file cannot be read.
    Feeds:   main."""
    seen = collections.defaultdict(list)
    for path in tracked_files("docs"):
        if re.match(r"docs/volume_\d_\w+/\d.*\.md$", path):
            prose = re.sub(r"^ *```.*?^ *```", "", _text(path), flags=re.M | re.S)
            for number in re.findall(r"^#+ (\d+(?:\.\d+){2,})(?=\s)", prose, re.M):
                seen[number].append(path)
    return [f"{number} is the number of {len(paths)} headings: {', '.join(sorted(set(paths)))}"
            for number, paths in sorted(seen.items()) if len(paths) > 1]


def main():
    """Purpose: run the check, print each problem.
    Inputs:  none.
    Returns: exit status: 0 when nothing is wrong, 1 otherwise.
    Fails:   as used_twice and pending_topics.
    Feeds:   tests/docs/run.py."""
    at = docs_stage()
    topics, problems = pending_topics()
    problems += used_twice()
    for path in tracked_files():
        for token in sorted(set(REFERENCE.findall(_text(path)))):
            if token not in topics:
                problems.append(f"{path}: {token} names no pending topic")
    if at != "branch":
        problems += [f"{path}: still pending: land its branch with scripts/dev/land.py" for path in tracked_files(PENDING)]
    if at == "main":
        problems += [f"{path}: not folded: run scripts/docs/review_ledger.py --fold on the rc branch"
                     for path in tracked_files(BRANCHES)]
    for line in problems:
        print(f"  {line}")
    print(f"{len(problems)} problem(s)" if problems else f"every number is given once; {len(topics)} pending ({at})")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
