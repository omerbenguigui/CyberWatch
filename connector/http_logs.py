"""Local inspection of dedicated combined access logs. Never retain request strings."""

import ipaddress
import re
from collections import Counter, deque
from datetime import UTC, datetime
from urllib.parse import unquote_plus

COMBINED = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "[A-Z]+ (\S+) HTTP/[\d.]+" (\d{3}) ')
SQL = re.compile(r"\bunion\s+(?:all\s+)?select\b|\b(?:sleep|benchmark)\s*\(", re.I)
SCRIPT = re.compile(r"<\s*script\b|\bon(?:error|load)\s*=|javascript:", re.I)


class RequestWindow:
    def __init__(self):
        self.times = deque()
        self.peers = Counter()
        self.counts = dict(requests=0, sql_signals=0, script_signals=0, bursts=0)
        self.last_burst = None

    def accept(self, line):
        m = COMBINED.match(line)
        if not m:
            raise ValueError("Expected a combined access log")
        ip = str(ipaddress.ip_address(m[1]))
        when = datetime.strptime(m[2], "%d/%b/%Y:%H:%M:%S %z").timestamp()
        if not -30 <= datetime.now(UTC).timestamp() - when <= 300:
            raise ValueError("Stale request")
        target = unquote_plus(m[3][:8192])
        signals = []
        self.counts["requests"] += 1
        for pattern, key, title in (
            (SQL, "sql_signals", "SQL-like request"),
            (SCRIPT, "script_signals", "Script-like request"),
        ):
            if pattern.search(target):
                self.counts[key] += 1
                signals.append(title)
        while self.times and (self.times[0][0] <= when - 60 or len(self.times) >= 50000):
            _, peer = self.times.popleft()
            self.peers[peer] -= 1
            if not self.peers[peer]:
                del self.peers[peer]
        self.times.append((when, ip))
        self.peers[ip] += 1
        if (
            len(self.times) >= 600
            and len(self.peers) >= 30
            and (self.last_burst is None or when - self.last_burst >= 60)
        ):
            self.last_burst = when
            self.counts["bursts"] += 1
            signals.append("Distributed traffic spike")
        return signals
