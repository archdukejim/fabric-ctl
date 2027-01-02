import collections
import threading
import time

PER_MINUTE = 120            # one number for every client (decision 2.1.3.9, point 4)


class CallLimit:
    """How many calls each client has made in the last minute (manual 1.3.3.3.4), kept in fabric-agent's memory: a
    restart forgets it, which only ever allows more."""

    def __init__(self, per_minute=PER_MINUTE, clock=time.monotonic):
        """Purpose: a limit of calls a minute for each client.
        Inputs:  per_minute — int; clock — a function giving seconds (tests pass their own).
        Returns: None.
        Fails:   never.
        Feeds:   LIMIT; tests."""
        self.per_minute, self.clock = per_minute, clock
        self.calls, self.lock = {}, threading.Lock()

    def allow(self, name):
        """Purpose: count one call of a client, unless it has made its minute's calls already.
        Inputs:  name — the client's name.
        Returns: bool — False when the call is over the limit (it is not counted).
        Fails:   never.
        Feeds:   agent/authorize_client."""
        now = self.clock()
        with self.lock:
            calls = self.calls.setdefault(name, collections.deque())
            while calls and calls[0] <= now - 60:
                calls.popleft()
            if len(calls) >= self.per_minute:
                return False
            calls.append(now)
            return True


LIMIT = CallLimit()
