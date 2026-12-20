"""Give a landed branch's pending topics their numbers and put them in their subchapters (decision 2.1.1.114)."""
import os
import re
import subprocess

from pending_topics import REFERENCE, pending_topics, subchapter_file
from product_code import REPO, tracked_files


def _git(*args):
    """Purpose: git's output in this checkout.
    Inputs:  args — git's arguments.
    Returns: str.
    Fails:   subprocess.CalledProcessError if git fails.
    Feeds:   highest_numbers, number_topics."""
    return subprocess.run(["git", "-C", REPO, *args], capture_output=True, check=True).stdout.decode("utf-8")


def highest_numbers(subchapters, remote):
    """Purpose: the highest topic number used in each subchapter, here and on main, every rc/* and every dev/*.
    Inputs:  subchapters — "V.C.S" each; remote — the remote whose fetched branches are read.
    Returns: {subchapter: int}, 0 when it has no topic.
    Fails:   as _git; OSError if a file cannot be read.
    Feeds:   number_topics."""
    refs = _git("for-each-ref", "--format=%(refname)", *(f"refs/remotes/{remote}/{b}" for b in ("main", "rc", "dev")))
    texts = {number: [_read(subchapter_file(number))] for number in subchapters}
    for ref in refs.split():
        for path in _git("ls-tree", "-r", "--name-only", ref, "docs/").splitlines():
            number = os.path.basename(path).split("-")[0]
            if number in texts and re.match(r"docs/volume_\d_\w+/", path):
                texts[number].append(_git("show", f"{ref}:{path}"))
    return {number: max([int(t) for text in found for t in re.findall(
        rf"^(?:#+ |\s*- \[?){re.escape(number)}\.(\d+)\b", text, re.M)] or [0]) for number, found in texts.items()}


def _read(path):
    with open(os.path.join(REPO, path), encoding="utf-8", newline="") as f:
        return f.read()


def _write(path, text):
    with open(os.path.join(REPO, path), "w", encoding="utf-8", newline="") as f:
        f.write(text)


def _add_to_list(text, line, number, start):
    """Purpose: add a topic to a list of a subchapter's topics, after its last one.
    Inputs:  text — the file; line — "<V.C.S.T> <title>"; number — "V.C.S"; start — where in text to look from.
    Returns: the text; unchanged when nothing there lists the subchapter's topics.
    Fails:   never.
    Feeds:   number_topics."""
    listed = list(re.finditer(rf"^([ ]*)- \[?{re.escape(number)}\.\d+\b.*\n(?:\1[ ]+\S.*\n)*", text[start:], re.M))
    if not listed:
        return text
    at = start + listed[-1].end()
    return f"{text[:at]}{listed[-1][1]}- {line}\n{text[at:]}"


def number_topics(remote="origin"):
    """Purpose: number every pending topic, append it to its subchapter, list it, and replace every reference to it.
    Inputs:  remote — as highest_numbers; its branches must be fetched.
    Returns: (numbers, written, removed): numbers — {token: "V.C.S.T"}; written and removed — repository-relative paths.
    Fails:   ValueError if a pending topic is malformed (pending_topics' problems); as highest_numbers.
    Feeds:   land.py."""
    topics, problems = pending_topics()
    if problems:
        raise ValueError("; ".join(problems))
    highest = highest_numbers({t["subchapter"] for t in topics.values()}, remote)
    numbers, written = {}, set()
    for token, topic in topics.items():
        sub = topic["subchapter"]
        highest[sub] += 1
        numbers[token] = f"{sub}.{highest[sub]}"
        path = subchapter_file(sub)
        text, line = _read(path), f"{token} {topic['title']}"
        head = text.index("\n## ") if "\n## " in text else len(text)
        text = _add_to_list(text[:head], line, sub, 0) + text[head:]
        _write(path, text.rstrip("\n") + "\n\n" + topic["text"].strip("\n") + "\n")
        index = f"{os.path.dirname(path)}/README.md"
        listed = _add_to_list(_read(index), line, sub, 0)
        if listed != _read(index):
            _write(index, listed)
            written.add(index)
        written.add(path)
        os.remove(os.path.join(REPO, topic["path"]))
        if not os.listdir(os.path.join(REPO, os.path.dirname(topic["path"]))):
            os.removedirs(os.path.join(REPO, os.path.dirname(topic["path"])))
    anchors = {t.replace(".", "").lower(): n.replace(".", "") for t, n in numbers.items()}
    for path in tracked_files():
        try:
            text = _read(path)
        except UnicodeDecodeError:
            continue
        new = REFERENCE.sub(lambda m: numbers.get(m[0], m[0]), text)
        for old in sorted(anchors, key=len, reverse=True):      # the longest first: new-ci-light before new-ci
            new = re.sub(rf"(?<=#){re.escape(old)}(?=[-)])", anchors[old], new)
        if new != text:
            _write(path, new)
            written.add(path)
    return numbers, written, {t["path"] for t in topics.values()}
