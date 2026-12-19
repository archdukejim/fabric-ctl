"""New topics of a feature branch, each a file until it lands (decision 2.1.1.114, manual 3.1.4.3):
docs/pending/<branch>/<V.C.S>.NEW-<name>.md, whose first line is `## <V.C.S>.NEW-<name> <title>`."""
import os
import re

from product_code import REPO, tracked_files

PENDING = "docs/pending/"
TOKEN = r"\d+\.\d+\.\d+\.NEW-[a-z0-9]+(?:-[a-z0-9]+)*"
# a whole name only: never NEW-ci inside NEW-ci-light, nor 1.1.1 inside 2.1.1.1
REFERENCE = re.compile(rf"(?<![\w.]){TOKEN}(?![\w-])")


def subchapter_file(number):
    """Purpose: the file of a subchapter.
    Inputs:  number — "V.C.S".
    Returns: its repository-relative path, or None when the manual has none.
    Fails:   never.
    Feeds:   pending_topics, scripts/dev/number_topics.py, tests/docs/check_consistency.py."""
    found = [p for p in tracked_files("docs") if re.match(rf"docs/volume_\d_\w+/{re.escape(number)}-", p)]
    return found[0] if len(found) == 1 else None


def pending_topics():
    """Purpose: every pending topic here, and what is wrong with them.
    Inputs:  none (docs/pending/).
    Returns: (topics, problems): topics — {token: {path, subchapter, title, text}} in name order; problems — str
             each: a misplaced or misnamed file, a heading not the file's, no such subchapter, a name taken twice.
    Fails:   OSError / UnicodeDecodeError if a file cannot be read.
    Feeds:   scripts/dev/number_topics.py, tests/docs/check_numbers.py."""
    topics, problems = {}, []
    for path in sorted(tracked_files(PENDING), key=lambda p: p[:-3]):
        token = os.path.basename(path)[:-3]
        if path.count("/") != 3 or not path.endswith(".md") or not re.fullmatch(TOKEN, token):
            problems.append(f"{path}: a pending topic is {PENDING}<branch>/<V.C.S>.NEW-<name>.md")
            continue
        with open(os.path.join(REPO, path), encoding="utf-8") as f:
            text = f.read()
        heading = re.match(rf"## {re.escape(token)} (\S.*)\n", text)
        number = token.split(".NEW-")[0]
        if not heading:
            problems.append(f"{path}: its first line must be `## {token} <title>`")
        elif not subchapter_file(number):
            problems.append(f"{path}: the manual has no subchapter {number}")
        elif token in topics:
            problems.append(f"{path}: {token} is also {topics[token]['path']}")
        else:
            topics[token] = {"path": path, "subchapter": number, "title": heading[1].strip(), "text": text}
    return topics, problems
