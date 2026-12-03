"""Rate limits. In-memory, per server instance: good enough to stop casual abuse on a demo,
NOT a real quota (serverless instances do not share memory). Production plan: Redis/Upstash counters
keyed by user id or IP, enforced at the edge."""
import time
from collections import defaultdict, deque

_hits = defaultdict(deque)
_global = deque()


def allow(key, per_min=6, per_hour=40, global_per_hour=200):
    now = time.time()
    for dq, win in ((_global, 3600),):
        while dq and now - dq[0] > win:
            dq.popleft()
    if len(_global) >= global_per_hour:
        return False, "The demo is busy right now. Try again in a few minutes."
    dq = _hits[key]
    while dq and now - dq[0] > 3600:
        dq.popleft()
    if len(dq) >= per_hour:
        return False, "Hourly limit reached for this demo. Try again later."
    if sum(1 for t in dq if now - t < 60) >= per_min:
        return False, "Too many checks in a minute. Wait a moment and try again."
    dq.append(now)
    _global.append(now)
    if len(_hits) > 5000:
        _hits.clear()
    return True, ""
