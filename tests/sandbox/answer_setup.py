#!/usr/bin/env python3
"""Answer `fabricctl setup --terminal` in a terminal of its own, as a person at the keyboard does, inside the
sandbox's box (tests/sandbox/rebuild.sh, ROUTE=question; manual 1.3.7.16.4 as built). Setup's unattended route
never asks, so a question only a person is asked has no other way to be proven on real containers.

    python3 answer_setup.py <rules.json> <transcript>

rules.json: [[<regular expression>, <answer>], ...], tried in order against the end of what the terminal shows
once it waits for a line. An answer {"file": <path>} is that file's first line, so a secret is never in the rules
nor on a command line. A rule with a third element "last" is setup's last question (the plan's Proceed): after it
nothing is typed, since a step's progress line can look like a question. A question no rule names gets Enter: its default, as the acceptance route of every setup
mode takes it (global rule 9). The same question answered by Enter five times running is a default setup refuses:
stopped, and said. Exit status: setup's own; 3 for a refused default; 4 after 15 minutes without a line.
"""
import json
import os
import pty
import re
import select
import sys
import time

ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
WAITS = re.compile(r"(: |\? |\] )$")          # a prompt: the line is not ended, and nothing more comes


def answer_for(rules, tail):
    """Purpose: the answer a waiting question gets.
    Inputs:  rules — [[pattern, answer or {"file": path}]]; tail — the end of the screen, colours removed.
    Returns: (the text to type, the rule's pattern or None when it is the default's Enter, whether it is the last).
    Fails:   OSError for an answer's file that cannot be read.
    Feeds:   main."""
    for pattern, answer, *more in rules:
        if re.search(pattern, tail):
            if isinstance(answer, dict):
                with open(answer["file"]) as f:
                    return f.readline().rstrip("\n"), pattern, "last" in more
            return answer, pattern, "last" in more
    return "", None, False


def main(argv):
    """Purpose: run setup in a pty and answer it until it ends.
    Inputs:  argv — [rules.json, transcript].
    Returns: exit status, as the module says.
    Fails:   OSError / ValueError for the rules file.
    Feeds:   tests/sandbox/rebuild.sh."""
    with open(argv[0]) as f:
        rules = json.load(f)
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp("fabricctl", ["fabricctl", "setup", "--terminal"])
    screen, last, enters, status, answering = "", time.time(), {}, None, True
    with open(argv[1], "w") as out:
        while True:
            ready, _, _ = select.select([fd], [], [], 2)
            if ready:
                try:
                    data = os.read(fd, 4096).decode("utf-8", "replace")
                except OSError:
                    break
                if not data:
                    break
                screen, last = screen + data, time.time()
                out.write(data)
                out.flush()
                continue
            tail = ANSI.sub("", screen[-600:])
            if answering and WAITS.search(tail) and time.time() - last >= 2:
                text, rule, final = answer_for(rules, tail)
                answering = not final
                asked = tail.strip().splitlines()[-1][-160:]
                if rule is None:
                    enters[asked] = enters.get(asked, 0) + 1
                    if enters[asked] >= 5:
                        print(f"setup refuses the default of: {asked}", flush=True)
                        os.kill(pid, 9)
                        status = 3
                        break
                print(f"asked: {asked} -> {'(a rule)' if rule else '(Enter)'}", flush=True)
                os.write(fd, (text + "\r").encode())
                screen, last = "", time.time()
            elif time.time() - last > 900:
                print("no output for 15 minutes: stopped", flush=True)
                os.kill(pid, 9)
                status = 4
                break
    _, waited = os.waitpid(pid, 0)
    return status if status is not None else os.waitstatus_to_exitcode(waited)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
