import time
from collections import defaultdict


class IPRateLimiter:
    def __init__(self, max_requests: int = 120, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window = window_seconds
        self.requests = defaultdict(list)

    def is_allowed(self, client_ip: str) -> bool:
        if client_ip in ("127.0.0.1", "::1", "localhost", "unknown"):
            return True
        now = time.time()
        cutoff = now - self.window
        self.requests[client_ip] = [t for t in self.requests[client_ip] if t > cutoff]
        if len(self.requests[client_ip]) >= self.max_requests:
            return False
        self.requests[client_ip].append(now)
        return True


ip_limiter = IPRateLimiter(max_requests=120, window_seconds=60)
