#!/usr/bin/env python3
"""The calls a minute a client is held to (clients/call_limit; manual 1.3.3.3.4; decision 2.1.3.9, point 4).
    python3 tests/clients/call_limit_test.py
"""
from _checks import check, done
from fabriclib.clients.call_limit import LIMIT, PER_MINUTE, CallLimit

now = [1000.0]
limit = CallLimit(clock=lambda: now[0])
check("the number is 120, one for every client", PER_MINUTE == 120 and LIMIT.per_minute == 120)
check("a client's first 120 calls in a minute pass", all(limit.allow("pxe") for _ in range(120)))
check("refused: its 121st, and the one after", not limit.allow("pxe") and not limit.allow("pxe"))
check("another client is not held by it", limit.allow("other"))
now[0] += 59.9
check("refused still, a moment before the minute is over", not limit.allow("pxe"))
now[0] += 0.2
check("the minute over, it calls again: a refused call was never counted",
      all(limit.allow("pxe") for _ in range(120)) and not limit.allow("pxe"))
spread = CallLimit(per_minute=3, clock=lambda: now[0])
seen = []
for step in (0, 10, 10, 10, 29, 2):
    now[0] += step
    seen.append(spread.allow("x"))
check("the minute slides: a call passes as soon as the oldest of the last three is a minute old",
      seen == [True, True, True, False, False, True], seen)
done()
